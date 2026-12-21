#!/usr/bin/env python3
"""Build the ELF64 corpus and record the inputs/stages behind each checksum.

The corpus is the qualification input for the 1.0 core: both declared ISAs,
both declared toolchains (Android NDK and Linux GNU), executable and shared
library containers, debug and stripped variants, plus one explicit raw
mapping per ISA extracted from a corpus program.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess


CORPUS = Path(__file__).resolve().parent
ROOT = CORPUS.parents[1]


def run(argv):
    return subprocess.run(argv, cwd=ROOT, text=True, check=True, timeout=60,
                          stdout=subprocess.PIPE).stdout


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expand(flag, toolchain):
    return flag.replace("${NDK_TOOLCHAIN}", str(toolchain)).replace("${CORPUS}", str(CORPUS))


def build_raw(output, config, symbols, clang, objcopy, nm, binary):
    """Extract one executable .text mapping and its explicit symbol addresses."""
    text = output / (binary.stem + ".text")
    run([str(objcopy), "-O", "binary", "--only-section=.text", str(binary), str(text)])
    data = binary.read_bytes()
    section_offset = struct.unpack_from("<Q", data, 40)[0]
    stride, count, names_index = struct.unpack_from("<HHH", data, 58)

    def section(index):
        at = section_offset + stride * index
        name = struct.unpack_from("<I", data, at)[0]
        address = struct.unpack_from("<Q", data, at + 16)[0]
        offset = struct.unpack_from("<Q", data, at + 24)[0]
        return name, address, offset

    names_at = section(names_index)[2]
    names = data[names_at:]
    base = None
    for index in range(count):
        name, address, _ = section(index)
        if names[name:names.index(b"\0", name)] == b".text":
            base = address
    if base is None:
        raise RuntimeError(f"{binary.name}: missing .text")
    addresses = {}
    for line in run([str(nm), str(binary)]).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in symbols:
            addresses[parts[2]] = int(parts[0], 16)
    if set(addresses) != set(symbols):
        raise RuntimeError(f"{binary.name}: missing raw symbols {sorted(set(symbols) - set(addresses))}")
    payload = text.read_bytes()
    if not payload:
        raise RuntimeError(f"{binary.name}: empty .text")
    if any(not base <= address < base + len(payload) for address in addresses.values()):
        raise RuntimeError(f"{binary.name}: raw symbol outside the extracted .text")
    raw = output / f"raw-{binary.stem}.bin"
    raw.write_bytes(payload)
    return {"file": raw.name, "sha256": sha256(raw), "base": base,
            "entry": addresses[config["entry_symbol"]], "symbols": addresses,
            "raw_limits": config["limits"]}


def generate(output, clang, linker, strip):
    config = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
    output.mkdir(parents=True, exist_ok=True)
    toolchain = clang.parent.parent
    tools = {
        "clang": run([clang, "--version"]).splitlines()[0],
        "lld": run([linker, "--version"]).splitlines()[0],
        "strip": run([strip, "--version"]).splitlines(),
        "nm": run([clang.parent / "llvm-nm", "--version"]).splitlines()[0],
        "objcopy": run([clang.parent / "llvm-objcopy", "--version"]).splitlines()[0],
    }
    samples, raw = [], []
    debug_binaries = {}
    for target, spec in config["targets"].items():
        for program in config["programs"]:
            stem = f"{program['id']}-{spec['suffix']}"
            debug = output / f"{stem}-debug.elf"
            stripped = output / f"{stem}-stripped.elf"
            flags = [f"--target={spec['triple']}", *config["compiler_flags"], *spec["extra_flags"],
                     *program["flags"]]
            expanded_flags = [expand(flag, toolchain) for flag in flags]
            run([str(clang), f"--ld-path={linker}", *expanded_flags, program["source"], "-o", str(debug)])
            run([str(strip), *config["strip_flags"], str(debug), "-o", str(stripped)])
            common = {
                "program": program["id"], "origin": program["origin"],
                "license": program["license"], "public": program["public"],
                "reason": program["reason"], "source": program["source"],
                "source_sha256": sha256(ROOT / program["source"]),
                "architecture": target, "target": spec["triple"], "toolchain": spec["toolchain"],
                "abi": spec["abi"], "profile_abi": spec["profile_abi"],
                "format": "ELF64 little-endian", "limits": config["limits"],
                "elf_machine": spec["elf_machine"], "elf_type": program["elf_type"],
                "mint_arch": spec["mint_arch"], "toolchain_versions": tools,
                "compiler_flags": [*config["compiler_flags"], *spec["extra_flags"], *program["flags"]],
                "expect": program["expect"],
            }
            for variant, binary in (("debug", debug), ("stripped", stripped)):
                samples.append({
                    **common, "variant": variant, "file": binary.name,
                    "sha256": sha256(binary),
                    "strip_flags": config["strip_flags"] if variant == "stripped" else [],
                    "stripped_from": debug.name if variant == "stripped" else None,
                })
            debug_binaries[stem] = debug
    raw_config = config["raw"]
    public_program = next(p for p in config["programs"] if p["id"] == raw_config["program"])
    for target, spec in config["targets"].items():
        if spec["toolchain"] != raw_config["toolchain"]:
            continue
        entry = build_raw(output, raw_config, raw_config["symbols"], clang,
                          clang.parent / "llvm-objcopy", clang.parent / "llvm-nm",
                          debug_binaries[f"{raw_config['program']}-{spec['suffix']}"])
        raw.append({"architecture": target, "mint_arch": spec["mint_arch"],
                    "program": raw_config["program"], "target": spec["triple"],
                    "abi": spec["abi"], "toolchain": spec["toolchain"],
                    "format": "raw .text mapping", "public": public_program["public"],
                    "origin": public_program["origin"], "license": public_program["license"],
                    "reason": public_program["reason"],
                    "source_sha256": sha256(ROOT / public_program["source"]),
                    "compiler_flags": [*config["compiler_flags"], *spec["extra_flags"],
                                       *public_program["flags"]],
                    "toolchain_versions": tools,
                    "source": public_program["source"],
                    "expect": {"functions": ["record_entry", "count_category"],
                               "calls": [["record_entry", "count_category"]],
                               "loops": ["count_category"]},
                    "limits": config["limits"], **entry})
    generated = output / "manifest.json"
    temporary = generated.with_suffix(".tmp")
    temporary.write_text(json.dumps({"schema": config["schema"],
                                     "distribution": config["distribution"],
                                     "samples": samples, "raw": raw},
                                    indent=2) + "\n", encoding="utf-8")
    temporary.replace(generated)


def add_build_arguments(parser):
    for tool in ("clang", "linker", "strip"):
        # LLD selects its driver from argv[0], so keep the ld.lld symlink name.
        parser.add_argument(f"--{tool}", required=True, type=lambda path: Path(path).absolute())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=lambda path: Path(path).resolve())
    add_build_arguments(parser)
    args = parser.parse_args()
    generate(args.output, args.clang, args.linker, args.strip)
