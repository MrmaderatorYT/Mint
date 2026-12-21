#!/usr/bin/env python3
"""Build the secondary-profile qualification corpus and record its provenance.

The corpus covers the containers and ISAs that stay outside the 1.0 core: 32-bit
ARM, Thumb, x86-32, RV32, RV64, big-endian AArch64, PE32, PE32+ and 64-bit
Mach-O. Every family is one freestanding program built from a repository source
with the Android NDK toolchain so the fixtures do not depend on the host SDK.
Nothing is executed: the binaries are only analysed as files.

Reference containers (ELF) also get a `--strip-all` derivative with the
unstripped parent recorded, matching the shape of the 1.0 core corpus.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


CORPUS = Path(__file__).resolve().parent
ROOT = CORPUS.parents[1]
MANIFEST = CORPUS / "scope04_manifest.json"


def run(argv):
    return subprocess.run(argv, cwd=ROOT, text=True, check=True, timeout=120,
                          stdout=subprocess.PIPE).stdout


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def version(argv):
    return run(argv).splitlines()[0].strip()


def build_elf(family, flags, source, output, clang, linker):
    run([str(clang), f"--ld-path={linker}", *flags, f"-Wl,-e,{family['entry']}",
         str(source), "-o", str(output)])


def build_pe(family, flags, source, output, clang, lld_link):
    obj = output.with_suffix(".obj")
    run([str(clang), *flags, "-c", str(source), "-o", str(obj)])
    run([str(lld_link), *family["link_flags"], f"/out:{output}", str(obj)])
    obj.unlink()


def build_macho(family, flags, source, output, clang, ld64, system_ld):
    obj = output.with_suffix(".o")
    run([str(clang), *flags, "-c", str(source), "-o", str(obj)])
    if family["link"] == "macho":
        run([str(ld64), "-arch", family["ld_arch"], *family["link_flags"], "-e",
             "_" + family["entry"], "-no_uuid", "-o", str(output), str(obj)])
    else:
        run([str(system_ld), "-arch", family["ld_arch"], *family["link_flags"],
             "-e", "_" + family["entry"], "-no_uuid", "-o", str(output), str(obj)])
    obj.unlink()


def generate(output, clang, linker, strip, lld_link=None, ld64=None, system_ld=None,
             families=()):
    clang, linker, strip = Path(clang), Path(linker), Path(strip)
    lld_link = Path(lld_link) if lld_link else None
    ld64 = Path(ld64) if ld64 else None
    system_ld = Path(system_ld) if system_ld else None
    config = json.loads(MANIFEST.read_text(encoding="utf-8"))
    output.mkdir(parents=True, exist_ok=True)
    tools = {
        "clang": version([clang, "--version"]),
        "ld.lld": version([linker, "--version"]),
        "strip": version([strip, "--version"]),
        "clang_sha256": sha256(clang),
    }
    if lld_link:
        tools["lld-link"] = version([lld_link, "--version"])
        tools["ld64.lld"] = version([ld64, "--version"])
    if system_ld:
        # ld -v writes its banner to stderr.
        result = subprocess.run([str(system_ld), "-v"], text=True, capture_output=True,
                                timeout=60)
        tools["host_ld"] = (result.stdout or result.stderr).splitlines()[0].strip()
    paths = {"clang": str(clang), "ld.lld": str(linker), "strip": str(strip),
             "lld-link": str(lld_link) if lld_link else None,
             "ld64.lld": str(ld64) if ld64 else None,
             "host_ld": str(system_ld) if system_ld else None}
    program = config["program"]
    source_sha256 = sha256(ROOT / program["source"])
    samples, skipped = [], {}
    for name, family in config["families"].items():
        if families and name not in families:
            continue
        needs = {"macho-system-ld": system_ld}.get(family["link"])
        if family["link"] in {"pe", "macho"} and not lld_link:
            skipped[name] = "lld-link/ld64.lld unavailable"
            continue
        if family["link"] == "macho-system-ld" and not needs:
            skipped[name] = "host ld unavailable for 32-bit Mach-O"
            continue
        flags = [f"--target={family['triple']}", *config["compiler_flags"], *family["flags"]]
        stem = f"{program['id']}-{name}"
        suffix = {"pe": "exe", "elf": "elf"}.get(family["link"], "macho")
        binaries = {}
        for variant in family["variants"]:
            output_file = output / f"{stem}-{variant}.{suffix}"
            if family["link"] == "elf":
                build_elf(family, flags, ROOT / program["source"], output_file, clang, linker)
            elif family["link"] == "pe":
                build_pe(family, flags, ROOT / program["source"], output_file, clang, lld_link)
            else:
                build_macho(family, flags, ROOT / program["source"], output_file, clang,
                            ld64, system_ld)
            binaries[variant] = output_file
        if "stripped" in binaries:
            run([str(strip), *config["strip_flags"], str(binaries["debug"]),
                 "-o", str(binaries["stripped"])])
        for variant, binary in binaries.items():
            samples.append({
                "family": name, "container": family["container"], "profile": family["profile"],
                "mint_arch": family["mint_arch"], "target": family["triple"],
                "abi": family["abi"], "byte_order": family["byte_order"],
                "variant": variant, "file": binary.name, "sha256": sha256(binary),
                "stripped_from": binaries["debug"].name if variant == "stripped" else None,
                "strip_flags": config["strip_flags"] if variant == "stripped" else [],
                "source": program["source"], "source_sha256": source_sha256,
                "origin": program["origin"], "license": program["license"],
                "expect": {key: program["expect"][key] for key in
                           ("functions", "multi_block", "abi")},
                "entry": family["entry"], "limits": config["limits"],
                "abi_supported": family.get("abi_supported", True),
                "strict_completeness": family.get("strict_completeness", True),
                "compiler_flags": flags, "link_flags": family.get("link_flags", []),
                "provenance_note": family["provenance_note"],
                "header": {key: value for key, value in family.items()
                           if key.startswith(("elf_", "pe_", "macho_")) or key == "patch"},
                "container_facts": family["container"], "toolchain_versions": tools,
            })
        print(f"Built {name}: {len(binaries)} variant(s)")
    generated = output / "manifest.json"
    temporary = generated.with_suffix(".tmp")
    temporary.write_text(json.dumps({"schema": config["schema"], "samples": samples,
                                     "skipped": skipped, "toolchain_versions": tools,
                                     "tools": paths},
                                    indent=2) + "\n", encoding="utf-8")
    temporary.replace(generated)


def add_build_arguments(parser):
    for tool in ("clang", "linker", "strip"):
        parser.add_argument(f"--{tool}", required=True, type=lambda path: Path(path).absolute())
    parser.add_argument("--lld-link", type=lambda path: Path(path).absolute())
    parser.add_argument("--ld64", type=lambda path: Path(path).absolute())
    parser.add_argument("--host-ld", type=lambda path: Path(path).absolute())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=lambda path: Path(path).resolve())
    add_build_arguments(parser)
    args = parser.parse_args()
    generate(args.output, args.clang, args.linker, args.strip,
             args.lld_link, args.ld64, args.host_ld)
