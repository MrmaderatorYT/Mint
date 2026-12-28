#!/usr/bin/env python3
"""Build the portable QA-04 cohort and inspect it statically with Mint."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import generate
import scope04
import scope04_verify as verify
from scope04 import ROOT, sha256
from scope04_verify import require


def load_manifest():
    config = json.loads((HERE / "manifest.json").read_text())
    matrix = json.loads((ROOT / "docs/production/support-matrix.json").read_text())
    groups = matrix["production_contract"]["profile_groups"]
    profiles = [name for group in groups.values() for name in group["profiles"]]
    require(sorted(config["profiles"]) == sorted(profiles), "production profile drift")
    sources = set()
    for item in config["programs"]:
        path = ROOT / item["source"]
        require(path.resolve().parent == HERE and path.suffix == ".c", "wrong source location")
        digest = sha256(path)
        require(item["source_sha256"] == digest, f"source drift: {path.name}")
        require(digest not in sources, f"duplicate program: {path.name}")
        sources.add(digest)
    require(len(sources) >= 10, "fewer than ten different portable programs")
    return config


def families(config):
    scope = json.loads(scope04.MANIFEST.read_text())
    targets = json.loads((HERE.parent / "manifest.json").read_text())["targets"]
    images = {f["profile"]: f for f in scope["families"].values()
              if f["profile"] in config["profiles"]}
    for name, profile in (("aarch64", "elf64-a64-le"), ("x86_64", "elf64-x64")):
        target = targets[name]
        images[profile] = dict(images["elf64-a64-be"], profile=profile, byte_order="little",
                               mint_arch=target["mint_arch"], triple=target["triple"],
                               abi=target["profile_abi"], elf_machine=target["elf_machine"])
    require(set(images) | {"raw-a64-le", "raw-x64"} == set(config["profiles"]),
            "no build recipe for production profile")
    for f in images.values():
        f["entry"] = "main"
        for unused in ("provenance_note", "variants", "patch"):
            f.pop(unused, None)
        f["variant"] = "debug" if f["link"] == "elf" else "release"
        f["stripped"] = False
        # A Mach-O debug map embeds the object path and its timestamp. These
        # are standalone release images without dSYMs or companion objects.
        if f["link"] == "macho":
            f["flags"] = [flag for flag in f["flags"] if flag not in ("-g", "-gdwarf-4")]
        f["flags"] = ["--target=" + f["triple"], *scope["compiler_flags"],
                      "-fno-unroll-loops", "-fdebug-compilation-dir=.", *f["flags"]]
        if f["link"] == "pe":
            f["link_flags"] = [flag.replace("/entry:scope_entry", "/entry:main")
                               for flag in f["link_flags"]]
    return images


def build(source, out, f, tools):
    flags = f["flags"]
    if f["link"] == "elf":
        scope04.build_elf(f, flags, source, out, tools / "clang", tools / "ld.lld")
    elif f["link"] == "pe":
        scope04.build_pe(f, flags, source, out, tools / "clang", tools / "lld-link")
    else:
        scope04.build_macho(f, flags, source, out, tools / "clang", tools / "ld64.lld", "ld")


def loop_graph(cfg, address, size, ir):
    """Require a reachable cycle in the helper, with all blocks inside the body."""
    graph = {}
    start_id = None
    for line in cfg.splitlines():
        block, start, end, *targets = map(int, line.split())
        require(address <= start < address + size and start <= end <= address + size,
                "out of range CFG block")
        # Predicated ARM operations get separate IR blocks at the same PC.
        # Zero bytes are legitimate only if the matching IR block does work.
        if start == end:
            marker = f"  block {block} [{start:#x}..{end:#x})"
            if targets:
                marker += " -> " + " ".join(map(str, targets))
            marker += "\n"
            body = ir.partition(marker)[2].partition("\n  block ")[0]
            op = r"\S+ = |branch\b" if targets else r"return\b"
            require(re.search(r"^\s+(?:" + op + ")", body, re.M), "empty synthetic block")
        require(block not in graph, "duplicate CFG block")
        graph[block] = targets
        if start == address:
            start_id = block
    require(start_id is not None and len(graph) >= 2, "missing multi-block entry")
    require(all(t in graph for row in graph.values() for t in row), "dangling CFG edge")
    done, active = set(), set()

    def cycle(block):
        if block in active:
            return True
        if block in done:
            return False
        active.add(block)
        found = any(cycle(t) for t in graph[block])
        active.remove(block)
        done.add(block)
        return found

    require(cycle(start_id), "no reachable loop in helper")
    return len(graph)


def check_project(run, arch, abi, address, temp):
    project = ["--project", str(temp / "edit.mint")]
    signature = "uint32_t(uint32_t* values, uint32_t n)"
    run(*project, "--allow-edits", "edit", hex(address), "prototype", f"@{abi} {signature}")
    model = run(*project, "abi", hex(address))
    require(f"Calling convention: {abi};" in model, "ABI changed on reopen")
    require(re.search(r"^arg 0 uint32_t\* .*\n\s+\+0: " + verify.ABI_SLOT[abi], model, re.M)
            and re.search(r"^arg 1 uint32_t .*\n\s+\+0: ", model, re.M),
            "typed argument storage missing after reopen")
    foreign = verify.ABI_FOREIGN[arch]
    run(*project, "--allow-edits", "edit", hex(address), "prototype", f"@{foreign} {signature}",
        rejection="incompatible")
    require(run(*project, "abi", hex(address)) == model, "rejected edit changed ABI storage")


def analyze(mint, image, f, entry, program, limits, raw=None):
    mapping = ["--raw", f["mint_arch"], hex(raw["base"]), hex(entry)] if raw else []

    def run(*args, rejection=None, prefix=mapping):
        result = subprocess.run([mint, image, *prefix, *args], text=True, capture_output=True,
                                timeout=limits["analysis_command_seconds"])
        if rejection:
            require(result.returncode > 0 and rejection in result.stderr,
                    f"missing {rejection} rejection: {result.stderr}")
        else:
            require(result.returncode == 0, f"{args} failed: {result.stderr}")
        return result.stdout

    binary_hash = sha256(image)
    data = json.loads(run("json"))
    require((data["arch"], data["format"], data["data_byte_order"]) ==
            (f["mint_arch"], f["container"], f["byte_order"]), "wrong decoded target")
    # Session::completenessScope reports the image ISA. ARM ELF can mix modes.
    image_profile = data["completeness"]["profile"]
    require(image_profile == f["profile"] or
            (f["profile"] == "elf32-thumb-base" and image_profile == "elf32-arm-base"),
            "wrong image profile")
    functions = data["functions"]
    caller = next((fn for fn in functions if fn["entry"] == entry), None)
    require(caller and not caller["incomplete"] and len(caller["calls"]) == 1,
            "missing main or its direct call")
    fn = functions[caller["calls"][0]]
    address = fn["entry"]
    require(address != entry and not fn["incomplete"], "missing complete helper")
    if raw:
        require(raw["symbols"][program["helper"]] == address, "raw call edge mismatch")
        run("json", prefix=[*mapping[:-1], hex(raw["base"] + image.stat().st_size + 4)],
            rejection="outside input")
    elif f["link"] == "elf":
        require(fn["displayName"] == program["helper"], "helper symbol mismatch")
    if not raw:
        with TemporaryDirectory(dir=image.parent) as tmp:
            check_project(run, f["mint_arch"], f["abi"], address, Path(tmp))
    rows = verify.listing(run, address, 3)
    body = [row for row in rows if int(row[0], 16) < address + fn["size"]]
    require(all("(bad)" not in row[1] for row in body), "undecoded instruction")
    if f["mint_arch"] == "arm":
        thumb = f["profile"] == "elf32-thumb-base"
        elf_entry = struct.unpack_from("<I", image.read_bytes(), 24)[0]
        widths = {len(verify.INSTRUCTION.fullmatch(row[1].strip())[1].split()) for row in body}
        require((elf_entry & 1) == thumb and
                (2 in widths and widths <= {2, 4} if thumb else widths == {4}),
                "ARM entry bit or helper instruction mode mismatch")
    ir = run("ir", hex(address))
    blocks = loop_graph(run("cfg", hex(address)), address, fn["size"], ir)
    verify.check_lift(lambda *_: ir, address)
    pseudo = run("decompile", hex(address))
    verify.check_decompile(lambda *_: pseudo, address)
    status = verify.STATUS.match(pseudo.splitlines()[0]).group(1)
    require(status == "complete" and "unmodelled" not in ir.splitlines()[0],
            f"incomplete helper: {ir.splitlines()[0]} {pseudo.splitlines()[:2]}")
    require(sha256(image) == binary_hash and sha256(ROOT / program["source"]) ==
            program["source_sha256"], "input changed during qualification")
    return dict(source=program["source"], source_sha256=program["source_sha256"],
                profile=f["profile"], image_profile=image_profile, file=image.name, binary_sha256=binary_hash,
                entry=entry, helper=address, instructions=fn["instructions"], blocks=blocks,
                decompile=status, ir=ir.splitlines()[0], status="pass",
                **({"base": raw["base"], "parent": raw["parent"]} if raw else {}))


def qualify(args, config, tools, f, item):
    name = Path(item["source"]).stem + "-" + f["profile"]
    image = args.output / (name + "." + {"elf": "elf", "pe": "exe"}.get(f["link"], "macho"))
    rows = []
    profile = f["profile"]
    try:
        build(item["source"], image, f, tools)
        require(image.stat().st_size <= config["limits"]["max_file_bytes"], "oversized image")
        entry, code = verify.inspect(image, dict(f, header=f))
        rows.append(analyze(args.mint, image, f, entry, item, config["limits"]))
        if profile in ("elf64-a64-le", "elf64-x64"):
            profile = profile.replace("elf64-", "raw-")
            raw = generate.build_raw(args.output, {"entry_symbol": "main", "limits": config["limits"]},
                                     ["main", item["helper"]], tools / "clang", tools / "llvm-objcopy",
                                     tools / "llvm-nm", image)
            raw_image = args.output / raw["file"]
            require(raw["entry"] == entry and raw_image.read_bytes() == code, "raw mapping mismatch")
            raw["parent"] = image.name
            rows.append(analyze(args.mint, raw_image, dict(f, profile=profile, container="raw"),
                                entry, item, config["limits"], raw))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"{name} {profile}: {exc}", file=sys.stderr)
        rows.append(dict(source=item["source"], profile=profile, status="failed", error=str(exc)))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--mint", required=True, type=Path)
    default_ndk = os.getenv("ANDROID_NDK_HOME", Path.home() / "Library/Android/sdk/ndk/28.2.13676358")
    parser.add_argument("--ndk", type=Path, default=default_ndk)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(exist_ok=True, parents=True)
    report = args.output / "results.json"
    report.write_text('{"status":"in_progress"}\n')
    config = load_manifest()
    images = families(config)
    tools = args.ndk.resolve() / "toolchains/llvm/prebuilt/darwin-x86_64/bin"
    versions = {name: scope04.version([tools / name, "--version"])
                for name in ("clang", "ld.lld", "lld-link", "ld64.lld", "llvm-objcopy", "llvm-nm")}
    ld = subprocess.run(["ld", "-v"], capture_output=True, text=True, timeout=15, check=True)
    versions["host_ld"] = (ld.stderr or ld.stdout).splitlines()[0]
    versions["clang_sha256"] = sha256(tools / "clang")
    versions["mint_sha256"] = sha256(args.mint)
    versions["engine_sha256"] = sha256(args.mint.parent / "libmint_engine.dylib")
    tasks = [(f, program) for f in images.values() for program in config["programs"]]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        batches = pool.map(lambda pair: qualify(args, config, tools, *pair), tasks)
        rows = [row for batch in batches for row in batch]
    passed = sum(row["status"] == "pass" for row in rows)
    total = len(config["programs"]) * len(config["profiles"])
    require(versions["mint_sha256"] == sha256(args.mint) and
            versions["engine_sha256"] == sha256(args.mint.parent / "libmint_engine.dylib"),
            "analyzer changed during qualification")
    status = "pass" if passed == total else "failed"
    for profile in ("raw-a64-le", "raw-x64"):
        parent = profile.replace("raw-", "elf64-")
        images[profile] = dict(profile=profile, parent=parent, container="raw", variant="text-only",
                               mint_arch=images[parent]["mint_arch"], abi=images[parent]["abi"],
                               byte_order="little", flags=["-O", "binary", "--only-section=.text"])
    result = dict(status=status, toolchains=versions, manifest_sha256=sha256(HERE / "manifest.json"),
                  profiles=images, rows=rows)
    report.write_text(json.dumps(result, indent=2) + "\n")
    print(f"{passed}/{total} portable program/profile checks passed")
    return int(status != "pass")


if __name__ == "__main__":
    sys.exit(main())
