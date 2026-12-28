"""Build the pinned standalone C programs and inspect their entry functions in Mint.

No network, upstream build scripts or execution of generated images. The caller
provides a local archive. Only the reviewed, digest-bound members are read.
"""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

from generate import CORPUS, sha256
from verify import (INSTRUCTION, STATUS, check_cfg, check_decompile, check_lift,
                    inspect_elf, require)


def read_sources(config, archive, directory):
    require(archive.stat().st_size <= 50 * 1024 * 1024 and
            sha256(archive) == config["archive_sha256"], "archive checksum mismatch")
    prefix = "C-" + config["revision"] + "/"
    wanted = {p["source"]: p["source_sha256"] for p in config["programs"]}
    license_file = config["license_file"]
    wanted[license_file] = config["license_sha256"]
    with tarfile.open(archive, "r:gz") as bundle:
        for name, digest in wanted.items():
            require(name == "LICENSE" or re.fullmatch(r"(?:[A-Za-z0-9_]+/)+[A-Za-z0-9_]+\.c", name),
                    f"unsafe archive path {name}")
            member = bundle.getmember(prefix + name)
            require(member.isfile() and 0 < member.size <= config["limits"]["max_source_bytes"],
                    f"invalid archive member {name}")
            data = bundle.extractfile(member).read()
            require(hashlib.sha256(data).hexdigest() == digest, f"wrong digest for {name}")
            if name != license_file:
                require(re.search(rb"\bint\s+main\s*\(", data), f"not standalone: {name}")
                path = directory / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(data)


def check_boundaries(disassembly, cfg, entry, size, instructions):
    """Use the ELF symbol extent, excluding linker padding after main."""
    starts = {int(x, 16) for x in re.findall(r"^\s*([0-9a-f]+):", disassembly, re.M)}
    require(entry in starts and len(starts) == instructions and "<unknown>" not in disassembly,
            "main instruction count disagrees with llvm-objdump")
    end = entry + size
    cursor = entry
    for start, stop in sorted(tuple(map(int, line.split()[1:3])) for line in cfg.splitlines()):
        require(start == cursor and start in starts and start < stop <= end,
                "CFG gap, overlap or misaligned start")
        cursor = stop
    require(cursor == end, "CFG does not cover main")


def qualify(config, archive, output, mint, clang, jobs):
    targets = json.loads((CORPUS / "manifest.json").read_text())["targets"]
    tools = {name: clang.with_name(name + clang.suffix) for name in ("ld.lld", "llvm-nm", "llvm-objdump")}
    tools["clang"] = clang
    limits = config["limits"]
    output.mkdir(exist_ok=True, parents=True)

    def run(args, *, cwd=None, timeout=limits["build_command_seconds"]):
        result = subprocess.run(args, cwd=cwd, text=True, capture_output=True, timeout=timeout)
        require(result.returncode == 0, f"{args[0]} exited {result.returncode}: {result.stderr[-750:]}")
        return result.stdout

    versions = {k: run([path, "--version"]).splitlines()[:3] for k, path in tools.items()}

    def inspect(task):
        program, profile = task
        name = program["source"]
        spec = targets[config["targets"][profile]]
        binary = (output / profile / name).with_suffix(".elf")
        binary.parent.mkdir(exist_ok=True, parents=True)
        run([clang, f"--target={spec['triple']}", f"--ld-path={tools['ld.lld']}",
             *config["compiler_flags"], name, *config["libraries"], "-o", binary], cwd=sources)
        require(binary.stat().st_size <= limits["max_file_bytes"], "image over budget")
        digest = sha256(binary)
        inspect_elf(binary, dict(spec, elf_type=3, variant="debug"))
        symbols = run([tools["llvm-nm"], "--defined-only", "-S", binary])
        matches = re.findall(r"^([\da-f]+) ([\da-f]+) T main$", symbols, re.M)
        require(len(matches) == 1, "expected one global main")
        entry, size = (int(x, 16) for x in matches[0])
        addr = hex(entry)
        reports = {}

        def probe(command, *args):
            reports[command] = run([mint, binary, command, *args], timeout=limits["analysis_command_seconds"])
            return reports[command]

        info = json.loads(probe("json"))
        require((info["format"], info["arch"], info["data_byte_order"], info["completeness"]["profile"])
                == ("ELF64", spec["mint_arch"], "little", profile), "wrong Mint image profile")
        functions = [f for f in info["functions"] if f["name"] == "main"]
        require(len(functions) == 1 and not functions[0]["incomplete"] and functions[0]["entry"] == entry and
                functions[0]["entryEvidence"] == "proven", "main disagrees with llvm-nm")
        first = probe("listing", addr).splitlines()[0].split("\t")
        require(int(first[0], 16) == entry and INSTRUCTION.fullmatch(first[1].strip()),
                "no decoded instruction at main")
        edges = check_cfg(probe, entry, size, 1)
        require(len(edges) > 1 or functions[0]["calls"], "empty or trivial driver")
        check_lift(probe, entry)
        check_decompile(probe, entry)
        text = reports["decompile"]
        require(re.search(r"\bmain\s*\(", text), "wrong decompiled function")
        lines = text.splitlines()
        state = STATUS.fullmatch(lines[0]).group(1)
        ir = re.search(r"(\d+) machine insns -> (\d+) ir ops(?:, (\d+) unmodelled)?", reports["ir"])
        insns, ops, unknown = (int(value or 0) for value in ir.groups())
        require(len(edges) == functions[0]["blocks"] and insns == functions[0]["instructions"]
                and insns > 0 and ops > 0 and unknown == 0, "inconsistent CFG or unmodelled IR")
        disassembly = run([tools["llvm-objdump"], "-d", "--start-address=" + addr,
                           "--stop-address=" + hex(entry + size), binary])
        check_boundaries(disassembly, reports["cfg"], entry, size, insns)
        require(sha256(binary) == digest, "binary changed while analyzing main")
        binary.with_suffix(".txt").write_text(text)
        row = dict(program, profile=profile, binary_sha256=digest, status="pass",
                   entry=addr, blocks=len(edges), instructions=insns, unmodelled=unknown, decompile=state)
        if state == "partial":
            row["reason"] = lines[1][12:-3]
        return row

    tasks = [(p, profile) for p in config["programs"] for profile in config["profiles"]]
    rows, failures = [], []
    with tempfile.TemporaryDirectory(prefix="mint-programs-") as temp, \
            concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        sources = Path(temp)
        read_sources(config, archive, sources)
        futures = [pool.submit(inspect, task) for task in tasks]
        for (p, profile), future in zip(tasks, futures):
            try:
                rows.append(future.result())
            except Exception as exc:
                failures.append(f"{profile} {p['source']}: {exc}")
    result = {"toolchains": versions, "targets": {k: targets[v] for k, v in config["targets"].items()},
              "rows": rows, "failures": failures}
    (output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    require(not failures, f"{len(failures)} failures in {output}/results.json\n" + "\n".join(failures[:10]))
    return result
