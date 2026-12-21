#!/usr/bin/env python3
"""Qualify the 1.0 core corpus against source-level facts through mint_headless.

Every sample is checked per support-matrix operation, not only as a whole file:
load, listing, cfg, lift, decompile, typed ABI storage, assembler round trip,
patch export and debug import for the ELF64 profiles; load, listing, cfg, lift
and decompile for the explicit raw mappings. The rejection half runs in the same
process: missing mapping, unaligned or outside entry, corrupted container,
unmapped patch, unknown mnemonic and an incompatible ABI override.
"""

import argparse
import datetime
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from generate import ROOT, add_build_arguments, generate, sha256
from manifest_check import validate

OPERATIONS = ("load", "listing", "cfg", "lift", "decompile", "typed_abi_storage",
              "assembler", "patch_export", "debug_import")
RAW_OPERATIONS = ("load", "listing", "cfg", "lift", "decompile")
# Position of argument 0 inside the ABI model's flat integer register file. The
# conventions keep their first integer argument register at different offsets,
# so the value separates a real AAPCS64/SysV64 model from a copied one.
ABI_ARGUMENT_ZERO = {"aapcs64": 0, "sysv64": 56}
# A convention that is legal on x86-64 but is not the image default there.
ABI_OVERRIDE = {"x86-64": ("windows64", 8)}
# The convention each architecture must reject as incompatible for its image.
ABI_FOREIGN = {"arm64": "windows64", "x86-64": "aapcs64"}
STATUS = re.compile(r"^/\* Decompilation status: (complete|partial) \*/$")
IR_HEADER = re.compile(r"^\S.*\(\d+ machine insns -> \d+ ir ops(?:, \d+ unmodelled)?\)$")
# "08 00 40 b9   ldr w8, [x0]": byte column, then the Capstone text.
INSTRUCTION = re.compile(r"^((?:[0-9a-f]{2} )+)\s+([a-z][a-z0-9.]*(?: .*)?)$")


def bump(coverage, names):
    for name in names:
        coverage[name] = coverage.get(name, 0) + 1


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def inspect_elf(binary, sample, *, check_variant=True):
    # Inspect these just-built, little-endian ELF64 fixtures independently of Mint.
    data = binary.read_bytes()
    require(data[:6] == b"\x7fELF\x02\x01", "not a little-endian ELF64 image")
    elf_type, machine = struct.unpack_from("<HH", data, 16)
    require(elf_type == sample["elf_type"] and machine == sample["elf_machine"],
            "unexpected ELF type or machine")
    entry = struct.unpack_from("<Q", data, 24)[0]
    section_offset = struct.unpack_from("<Q", data, 40)[0]
    stride, count, names_index = struct.unpack_from("<HHH", data, 58)
    require(stride >= 64 and names_index < count and section_offset + stride * count <= len(data),
            "invalid section table")

    def section(index):
        at = section_offset + stride * index
        name, kind = struct.unpack_from("<II", data, at)
        offset, size = struct.unpack_from("<QQ", data, at + 24)
        return name, kind, data[offset:offset + size]

    _, _, names = section(names_index)
    sections = {}
    for index in range(count):
        name, kind, payload = section(index)
        end = names.index(b"\0", name)
        if kind != 8:  # SHT_NOBITS has no file payload.
            sections[names[name:end].decode("ascii")] = payload
    if check_variant:
        debug = sample["variant"] == "debug"
        require((".debug_info" in sections) == debug and (".symtab" in sections) == debug,
                "variant does not have the required DWARF and static-symbol presence")
    require(sections.get(".text"), "missing executable code")
    return entry, sections[".text"]


class Probe:
    """One headless process per invocation keeps samples independent."""

    def __init__(self, tool, workdir):
        self.tool = tool
        self.workdir = workdir
        self.path = workdir / "probe.mint"
        self.number = 0

    def project(self):
        # One project per sample keeps edits, exports and diffs consistent while
        # an override still cannot leak into a neighbouring sample.
        return str(self.path)

    def __call__(self, binary, *args, project=False, edits=False):
        command = [self.tool, str(binary)]
        if project:
            command.extend(["--project", self.project()])
        if edits:
            command.append("--allow-edits")
        command.extend(args)
        result = subprocess.run(command, text=True, capture_output=True, timeout=30)
        require(result.returncode == 0,
                f"{binary.name}: {' '.join(args)} failed: {result.stderr.strip()}")
        return result.stdout

    def rejected(self, label, binary, *args, project=False, edits=False, expect=None):
        command = [self.tool, str(binary)]
        if project:
            # A rejection targets another image, so it needs its own project.
            self.number += 1
            command.extend(["--project", str(self.workdir / f"reject{self.number}.mint")])
        if edits:
            command.append("--allow-edits")
        command.extend(args)
        result = subprocess.run(command, text=True, capture_output=True, timeout=30)
        require(result.returncode != 0, f"{label}: expected a rejection, got exit 0")
        require(result.stderr.strip(), f"{label}: rejection carried no diagnostic")
        if expect:
            require(expect in result.stderr, f"{label}: unexpected diagnostic {result.stderr.strip()}")
        return result.stderr


def check_load(binary, sample, run):
    limits = sample["limits"]
    require(binary.stat().st_size <= limits["max_file_bytes"], "corpus sample exceeds its size limit")
    require(sha256(binary) == sample["sha256"], "binary hash does not match manifest")
    require(sha256(ROOT / sample["source"]) == sample["source_sha256"], "source hash does not match manifest")
    result = json.loads(run("json"))
    require((result["format"], result["arch"], result["data_byte_order"]) ==
            ("ELF64", sample["mint_arch"], "little"), "Mint reported wrong format or architecture")


def listing(run, address):
    rows = [row.split("\t") for row in run("listing", hex(address)).splitlines()]
    require(len(rows) >= 3, "listing is shorter than the function prologue")
    require(int(rows[0][0], 16) == address, "listing does not start at the function entry")
    for row in rows:
        require(len(row) >= 2, "listing row has no instruction column")
        require(INSTRUCTION.fullmatch(row[1].strip()),
                f"listing row is not decoded bytes and a mnemonic: {row[1]!r}")
    return rows


def check_cfg(run, address, size, minimum_blocks):
    rows = [list(map(int, row.split())) for row in run("cfg", hex(address)).splitlines()]
    require(rows, "empty CFG")
    edges = {block: set(targets) for block, _, _, *targets in rows}
    require(all(targets <= edges.keys() for targets in edges.values()), "dangling CFG edge")
    require(all(address <= start < address + size for _, start, *_ in rows),
            "CFG block lies outside the function body")
    require(len(edges) >= minimum_blocks, "fewer CFG blocks than the source shape has")
    return edges


def check_lift(run, address):
    lines = run("ir", hex(address)).splitlines()
    require(lines and IR_HEADER.match(lines[0]), "missing or malformed IR header")
    require(any(re.match(r"^\s+\S+ = ", line) or re.match(r"^\s+store ", line) for line in lines),
            "IR has no value definitions")


def check_decompile(run, address):
    text = run("decompile", hex(address))
    lines = text.splitlines()
    match = STATUS.match(lines[0]) if lines else None
    require(match, "Pseudo-C does not start with a decompilation status")
    require("{" in text and re.search(r"\breturn\b|;$", text, re.M), "missing pseudo-C body")
    if match.group(1) == "partial":
        reason = lines[1] if len(lines) > 1 else ""
        require(re.fullmatch(r"/\* partial: .+ \*/", reason),
                f"partial Pseudo-C does not name its reason: {reason!r}")


def check_abi(run, address, abi):
    model = run("abi", hex(address))
    if "No authoritative prototype" in model:
        # Stripped images carry no DWARF prototype; declare the image convention.
        run("edit", hex(address), "prototype",
            f"@{abi} void(uint64_t* a, uint64_t* b, uint64_t c)", project=True, edits=True)
        model = run("abi", hex(address), project=True)
    require(f"Calling convention: {abi};" in model, f"ABI model does not name {abi}")
    require(re.search(r"^arg 0 .*\n\s+\+0: register byte \d+,", model, re.M),
            f"{abi} leaves argument 0 without a register slot")
    if "arg 0 uint64_t*" in model:
        # Pointer arguments must use the integer register file of the ABI.
        require(f"+0: register byte {ABI_ARGUMENT_ZERO[abi]}," in model,
                f"{abi} does not place argument 0 in its first integer register")
    return model


def check_abi_override(run, address, arch):
    convention, slot = ABI_OVERRIDE[arch]
    run("edit", hex(address), "prototype",
        f"@{convention} void(uint64_t* a, uint64_t* b, uint64_t c)", project=True, edits=True)
    model = run("abi", hex(address), project=True)
    require(f"Calling convention: {convention};" in model,
            "explicit prototype did not select its convention")
    require(f"+0: register byte {slot}," in model,
            f"{convention} does not place argument 0 in its register")


def check_assembler(run, rows, address):
    match = INSTRUCTION.fullmatch(rows[0][1].strip())
    bytes_at, mnemonic = match.group(1).split(), match.group(2)
    assembled = run("asm-preview", hex(address), mnemonic, project=True, edits=True).strip()
    require(assembled.split() == bytes_at,
            f"assembler decoded {bytes_at!r} but produced {assembled!r}")


def check_patch_export(binary, workdir, run, address):
    export = workdir / f"{binary.stem}-patched.elf"
    run("edit", hex(address), "patch", "1f 20 03 d5", project=True, edits=True)
    run("export-patched", str(export), project=True, edits=True)
    require(export.is_file(), "patch export produced no file")
    require(export.stat().st_size == binary.stat().st_size, "patch export changed the file size")
    # Diff without the project: the base image must still hold the old bytes,
    # otherwise the export is compared with an already patched session.
    changed = [row.split("\t") for row in run("diff", str(export)).splitlines() if "\t" in row]
    require(len(changed) == 4, f"patch changed {len(changed)} bytes instead of 4")
    require(changed[0][0] == hex(address), "patch export began at the wrong address")
    written = [row[1].strip().split(" -> ")[1] for row in changed]
    require(written == [str(int(byte, 16)) for byte in ("1f", "20", "03", "d5")],
            f"patched export does not carry the new bytes: {written}")


def check_debug_import(binary, run, sample, address):
    location = run("source", hex(address)).strip()
    if sample["variant"] == "debug":
        require(Path(sample["source"]).name + ":" in location, f"lost DWARF source location for {address:#x}")
        dwarf = run("dwarf")
        layout = sample["expect"]["debug_type"]
        require(f"\ntype {layout['name']} size={layout['size']} " in dwarf,
                f"missing or incorrect DWARF layout for {layout['name']}")
        return
    require(not location, "stripped image unexpectedly has a source location")
    stripped_dwarf = run("dwarf")
    require("DWARF .debug_info is absent" in stripped_dwarf,
            "stripped image unexpectedly reports DWARF")


def check_sample(probe, workdir, binary, sample, debug_addresses, coverage):
    entry, code = inspect_elf(binary, sample)

    def run(*args, **options):
        return probe(binary, *args, **options)

    check_load(binary, sample, run)
    functions = json.loads(run("json"))["functions"]
    by_entry = {fn["entry"]: fn for fn in functions}
    by_name = {fn["displayName"].removesuffix("@plt"): fn for fn in functions}
    expect = sample["expect"]
    expected_names = set(expect["functions"]) | {name for edge in expect["calls"] for name in edge}
    if sample["variant"] == "debug":
        for name in sorted(expected_names):
            require(name in by_name, f"missing function {name}")
            debug_addresses[name] = by_name[name]["entry"]
    for name in sorted(expected_names):
        require(debug_addresses[name] in by_entry, f"missing discovered address for {name}")

    for name in expect["functions"]:
        function = by_entry[debug_addresses[name]]
        address, size = function["entry"], function["size"]
        require(function["instructions"] > 0 and not function["incomplete"], f"incomplete body for {name}")
        rows = listing(run, address)
        check_lift(run, address)
        check_decompile(run, address)
        check_cfg(run, address, size, 2 if name in expect["multi_block"] else 1)
        check_debug_import(binary, run, sample, address)
        bump(coverage, ("load", "listing", "cfg", "lift", "decompile", "debug_import"))
        if name in expect.get("abi", ()):
            check_abi(run, address, sample["profile_abi"])
            if sample["mint_arch"] in ABI_OVERRIDE:
                check_abi_override(run, address, sample["mint_arch"])
            bump(coverage, ("typed_abi_storage",))
        if name in expect.get("assembler", ()):
            check_assembler(run, rows, address)
            bump(coverage, ("assembler",))
    if "entry" in expect:
        require(debug_addresses[expect["entry"]] == entry, "ELF entry is not the expected function")
    for caller, callee in expect["calls"]:
        targets = {functions[index]["entry"] for index in by_entry[debug_addresses[caller]]["calls"]}
        require(debug_addresses[callee] in targets, f"missing call edge {caller} -> {callee}")
    if expect.get("multi_block"):
        check_patch_export(binary, workdir, run, debug_addresses[expect["multi_block"][0]])
        bump(coverage, ("patch_export",))
    return entry, code


def check_raw(probe, binary, sample, coverage):
    arch, base, entry = sample["mint_arch"], sample["base"], sample["entry"]
    require(binary.stat().st_size <= sample["limits"]["max_file_bytes"],
            "raw sample exceeds its size limit")
    require(sha256(binary) == sample["sha256"], "raw hash does not match manifest")
    mapping = ("--raw", arch, hex(base), hex(entry))

    def run(*args, **options):
        return probe(binary, *mapping, *args, **options)

    require("r-x" in run("summary"), "raw mapping is not executable")
    result = json.loads(run("json"))
    require((result["format"], result["arch"]) == ("raw", arch), "raw mapping reported the wrong mode")
    entries = {function["entry"] for function in result["functions"]}
    require(sample["entry"] in entries, "declared raw entry was not discovered")
    require(any(function["blocks"] >= 2 for function in result["functions"]),
            "no multi-block function in the raw mapping")
    rows = listing(run, entry)
    require(int(rows[0][0], 16) == entry, "raw listing does not start at the declared entry")
    check_lift(run, entry)
    check_decompile(run, entry)
    caller, helper = sample["symbols"]["record_entry"], sample["symbols"]["count_category"]
    check_cfg(run, caller, len(binary.read_bytes()) - (caller - base), 1)
    check_cfg(run, helper, len(binary.read_bytes()) - (helper - base), 2)
    by_entry = {function["entry"]: function for function in result["functions"]}
    targets = {result["functions"][index]["entry"] for index in by_entry[caller]["calls"]}
    require(helper in targets, "raw call edge to the helper is missing")
    bump(coverage, RAW_OPERATIONS)


def negative(directory, corpus_dir, probe, corpus):
    """Rejections that must stay explicit inside the qualified cells."""
    raw = next((corpus_dir / sample["file"] for sample in corpus["raw"]
                if sample["mint_arch"] == "x86-64"), None)
    require(raw is not None, "no x86-64 raw sample for the negative set")
    fixed = next((sample for sample in corpus["raw"] if sample["mint_arch"] == "arm64"), None)
    require(fixed is not None, "no AArch64 raw sample for the alignment rejection")
    elf = next(sample for sample in corpus["samples"]
               if sample["program"] == "workspace-demo" and sample["variant"] == "debug"
               and sample["mint_arch"] == "x86-64")
    binary = corpus_dir / elf["file"]
    target = next(function for function in json.loads(probe(binary, "json"))["functions"]
                  if function["name"] == "kind_name")["entry"]
    base, size = 0x10000, raw.stat().st_size

    # 1. A raw image without the explicit mapping is not guessed from the file.
    probe.rejected("raw without mapping", raw, "json", expect="bad-format")
    # 2. An entry outside the declared mapping, before it, and unaligned inside it.
    probe.rejected("raw entry past the mapping", raw, "--raw", "x86-64", hex(base),
                   hex(base + size + 4), "json", expect="outside input")
    probe.rejected("raw entry before the mapping", raw, "--raw", "x86-64", hex(base),
                   hex(base - 4), "json", expect="outside input")
    probe.rejected("unaligned raw entry", corpus_dir / fixed["file"], "--raw", "arm64",
                   hex(fixed["base"]), hex(fixed["base"] + 2), "json", expect="unaligned")
    # 3. A corrupted container header.
    broken = directory / "broken-header.elf"  # inside the negative work directory
    data = bytearray(binary.read_bytes())
    data[0] = 0
    broken.write_bytes(data)
    probe.rejected("corrupted ELF magic", broken, "json", expect="bad-format")
    # 4. A patch on an unmapped address and an unknown mnemonic.
    probe.rejected("patch outside the image", binary, "edit", hex(0x90000000), "patch", "90 90",
                   project=True, edits=True, expect="not mapped")
    probe.rejected("unknown mnemonic", binary, "asm-preview", hex(target), "bogus",
                   project=True, edits=True, expect="bad-format")
    # 5. A foreign calling convention for each image ABI.
    for arch, convention in ABI_FOREIGN.items():
        sample = next(sample for sample in corpus["samples"]
                      if sample["mint_arch"] == arch and sample["variant"] == "debug")
        image = corpus_dir / sample["file"]
        address = next(function for function in json.loads(probe(image, "json"))["functions"]
                       if not function["incomplete"] and function["name"] != "bcmp@plt")["entry"]
        probe.rejected(f"{arch} rejects {convention}", image, "edit", hex(address), "prototype",
                       f"@{convention} void(uint64_t* a)", project=True, edits=True,
                       expect="incompatible")


def verify(directory, tool, clang, linker, strip, report=None):
    corpus = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    # Provenance, digests and the public set are checked before any analysis, so
    # a corpus entry that lost its reason or moved under the analyzer is reported
    # as the manifest defect it is.
    incomplete = validate(corpus, base=directory, root=ROOT)
    require(not incomplete, "manifest is incomplete:\n  " + "\n  ".join(incomplete))
    require({sample["toolchain"] for sample in corpus["samples"]} == {"android", "linux"},
            "the corpus does not cover both declared toolchains")
    require({sample["elf_type"] for sample in corpus["samples"]} == {2, 3},
            "the corpus does not cover executables and shared libraries")
    require({sample["variant"] for sample in corpus["samples"]} == {"debug", "stripped"},
            "the corpus does not cover stripped and unstripped variants")
    with TemporaryDirectory(prefix="mint-corpus-rebuild-") as temporary:
        rebuilt = Path(temporary)
        generate(rebuilt, clang, linker, strip)
        require((rebuilt / "manifest.json").read_bytes() == (directory / "manifest.json").read_bytes(),
                "rebuilding into a separate directory changed the corpus manifest")
        debug_addresses, debug_layouts, coverage = {}, {}, {}
        for sample in corpus["samples"]:
            name, pair = sample["file"], (sample["architecture"], sample["program"])
            addresses = debug_addresses.setdefault(pair, {})
            workdir = directory / "probe" / pair[0] / pair[1] / sample["variant"]
            shutil.rmtree(workdir, ignore_errors=True)
            workdir.mkdir(parents=True)
            try:
                require(sha256(rebuilt / name) == sample["sha256"], "rebuild checksum mismatch")
                entry, code = check_sample(Probe(tool, workdir), workdir, directory / name,
                                           sample, addresses, coverage)
                if sample["variant"] == "debug":
                    debug_layouts[pair] = entry, code
                else:
                    require(debug_layouts[pair] == (entry, code), "strip changed executable code or entry")
            except (RuntimeError, ValueError, KeyError) as error:
                raise RuntimeError(f"{name}: {error}") from error
            print(f"Qualified {name} ({sample['sha256']})")
        require({sample["mint_arch"] for sample in corpus["raw"]} == {"arm64", "x86-64"},
                "raw samples do not cover both declared ISAs")
        workdir = directory / "probe" / "raw"
        shutil.rmtree(workdir, ignore_errors=True)
        workdir.mkdir(parents=True)
        for sample in corpus["raw"]:
            try:
                require(sha256(rebuilt / sample["file"]) == sample["sha256"],
                        "raw rebuild checksum mismatch")
                check_raw(Probe(tool, workdir), directory / sample["file"], sample, coverage)
            except (RuntimeError, ValueError, KeyError) as error:
                raise RuntimeError(f"{sample['file']}: {error}") from error
            print(f"Qualified {sample['file']} at {sample['base']:#x} entry {sample['entry']:#x}")
        missing = set(OPERATIONS) - set(coverage)
        require(not missing, f"operations without a qualified sample: {sorted(missing)}")
        if report:
            write_report(report, corpus, coverage)
        rejected_dir = directory / "probe" / "negative"
        shutil.rmtree(rejected_dir, ignore_errors=True)
        rejected_dir.mkdir(parents=True)
        negative(rejected_dir, directory, Probe(tool, rejected_dir), corpus)
        print("Rejected the negative set on both image ABIs and the raw mapping")
    print(f"Qualified provenance, rebuild, per-operation behaviour and rejections for "
          f"{len(corpus['samples'])} ELF64 and {len(corpus['raw'])} raw inputs.")


def write_report(directory, corpus, coverage):
    directory.mkdir(parents=True, exist_ok=True)
    versions = corpus["samples"][0]["toolchain_versions"]
    lines = ["# 1.0 core corpus qualification", "",
             "Generated by `quality/corpus/verify.py` from the corpus manifest.", "",
             f"- Run date: {datetime.date.today().isoformat()}",
             f"- ELF64 samples: {len(corpus['samples'])}",
             f"- raw mappings: {len(corpus['raw'])}",
             f"- toolchains: {', '.join(sorted({sample['target'] for sample in corpus['samples']}))}",
             f"- clang: {versions['clang']}",
             f"- strip: {versions['strip'][0]}",
             f"- negative subscriptions: {len(ABI_FOREIGN)} ABI rejections, raw boundary, corruption", "",
             "| Operation | Checked samples |", "| --- | --- |"]
    lines.extend(f"| {operation} | {coverage.get(operation, 0)} |" for operation in OPERATIONS)
    lines.extend(["", "## Qualified inputs", "", "| File | Target | SHA-256 |", "| --- | --- | --- |"])
    lines.extend(f"| {sample['file']} | {sample['target']} | `{sample['sha256']}` |"
                 for sample in corpus["samples"])
    lines.extend(f"| {sample['file']} | {sample['target']} at {sample['base']:#x} entry "
                 f"{sample['entry']:#x} | `{sample['sha256']}` |" for sample in corpus["raw"])
    directory.joinpath("results.json").write_text(
        json.dumps({"operations": {name: coverage.get(name, 0) for name in OPERATIONS},
                    "elf_samples": len(corpus["samples"]), "raw_samples": len(corpus["raw"])},
                   indent=2) + "\n", encoding="utf-8")
    directory.joinpath("report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=lambda path: Path(path).resolve())
    parser.add_argument("--headless", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--report", type=lambda path: Path(path).resolve())
    add_build_arguments(parser)
    args = parser.parse_args()
    try:
        verify(args.directory, args.headless, args.clang, args.linker, args.strip, args.report)
    except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
