#!/usr/bin/env python3
"""Qualify one secondary container/ISA family against source-level facts.

This is the second qualification slice next to the 1.0 core corpus. Each run
rebuilds the family from its source into a separate directory, compares the
result with the recorded provenance, and then checks the support-matrix
operations through mint_headless: container load, decoded listing, CFG bounds,
per-instruction IR, status-led pseudo-C, authoritative ABI storage, an assembler
round trip and a four-byte patch export. Rejections run in the same process.

The family is located in the evidence by the container header entry point and by
the direct call edges of the entry, so a container without symbols qualifies the
same way as one with DWARF.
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
import time

from scope04 import ROOT, add_build_arguments, generate, sha256

OPERATIONS = ("load", "listing", "cfg", "lift", "decompile", "typed_abi_storage",
              "assembler", "patch_export")
STATUS = re.compile(r"^/\* Decompilation status: (complete|partial) \*/$")
IR_HEADER = re.compile(r"^\S.*\(\d+ machine insns -> \d+ ir ops(?:, \d+ unmodelled)?\)$")
# "08 00 40 b9   ldr w8, [x0]": byte column, then the Capstone text.
# "(bad)" is Capstone's marker for bytes it could not decode; the row still has
# to carry decoded bytes, so an undecodable instruction stays visible.
INSTRUCTION = re.compile(r"^((?:[0-9a-f]{2} )+)\s+(\(bad\)|[a-z][a-z0-9.]*(?: .*)?)$")
MACHO_MAGIC = {b"\xcf\xfa\xed\xfe": ("<", 8), b"\xce\xfa\xed\xfe": ("<", 4)}
# Argument 0 slot of the ABI model's flat storage description.
ABI_SLOT = {"aapcs32": "register byte 0,", "aapcs64": "register byte 0,",
            "riscv32": "register byte 80,", "riscv64": "register byte 80,",
            "sysv64": "register byte 56,", "windows64": "register byte 8,",
            "cdecl32": "entry SP 4,"}
ABI_WORD = {"aapcs32": "uint32_t", "aapcs64": "uint64_t", "riscv32": "uint32_t",
            "riscv64": "uint64_t", "sysv64": "uint64_t", "windows64": "uint64_t",
            "cdecl32": "uint32_t"}
# A convention the image architecture must reject.
# Why a family is promoted or not; the report states it so it stands alone.
VERDICT = {
    "pe32plus-a64": "Stays experimental: the ABI model has no Windows ARM64 convention, so no "
                    "authoritative prototype can be placed and typed ABI storage cannot qualify.",
    "macho32-arm": "Stays experimental: qualified only after the Thumb-mode loader fix and with a "
                   "single run behind it; promoted once that history exists.",
}
DEFAULT_VERDICT = ("Promoted to production for load, listing, cfg, lift, decompile and typed ABI "
                   "storage. Assembler, patch export, debug import, interpreter and external "
                   "debug stay experimental.")
ABI_FOREIGN = {"arm": "sysv64", "arm64": "sysv64", "x86-32": "aapcs32",
               "x86-64": "aapcs64", "riscv32": "aapcs32", "riscv64": "aapcs64"}


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def bump(coverage, names):
    for name in names:
        coverage[name] = coverage.get(name, 0) + 1


def sections_elf(data, bits):
    order = "<" if data[5] == 1 else ">"
    wide = bits == 64
    header = 40 if wide else 32
    section_offset = struct.unpack_from(order + ("Q" if wide else "I"), data, header)[0]
    stride, count, names_index = struct.unpack_from(order + "HHH", data, header + (18 if wide else 14))
    require(stride >= (64 if wide else 40) and names_index < count
            and section_offset + stride * count <= len(data), "invalid section table")

    def section(index):
        at = section_offset + stride * index
        name = struct.unpack_from(order + "I", data, at)[0]
        offset, size = struct.unpack_from(order + ("QQ" if wide else "II"), data,
                                          at + (24 if wide else 16))
        return name, data[offset:offset + size]

    names = section(names_index)[1]
    found = {}
    for index in range(count):
        name, payload = section(index)
        found[names[name:names.index(b"\0", name)].decode("ascii", "replace")] = payload
    return found


def inspect_elf(binary, sample):
    data = binary.read_bytes()
    require(data[:4] == b"\x7fELF", "missing ELF magic")
    require(data[4] == sample["header"]["elf_class"], "unexpected ELF class")
    require(data[5] == {"little": 1, "big": 2}[sample["byte_order"]], "unexpected ELF byte order")
    order = "<" if sample["byte_order"] == "little" else ">"
    elf_type, machine = struct.unpack_from(order + "HH", data, 16)
    require((elf_type, machine) == (sample["header"]["elf_type"], sample["header"]["elf_machine"]),
            "unexpected ELF type or machine")
    entry = struct.unpack_from(order + ("I" if sample["header"]["elf_class"] == 1 else "Q"),
                               data, 24)[0]
    if machine == 40 and sample["header"]["elf_class"] == 1:
        # E_entry carries the ARM/Thumb interworking bit; entries are even.
        entry &= ~1
    sections = sections_elf(data, 64 if sample["header"]["elf_class"] == 2 else 32)
    require(sections.get(".text"), "missing executable code")
    if sample["variant"] == "debug":
        require(".debug_info" in sections and ".symtab" in sections,
                "debug sample lost DWARF or the static symbol table")
    else:
        require(".debug_info" not in sections and ".symtab" not in sections,
                "stripped sample still has DWARF or the static symbol table")
    return entry, sections[".text"]


def inspect_pe(binary, sample):
    data = binary.read_bytes()
    require(data[:2] == b"MZ", "missing MZ signature")
    pe_at = struct.unpack_from("<I", data, 0x3c)[0]
    require(data[pe_at:pe_at + 4] == b"PE\0\0", "missing PE signature")
    machine, section_count = struct.unpack_from("<HH", data, pe_at + 4)
    require(machine == sample["header"]["pe_machine"], "unexpected PE machine")
    optional = pe_at + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    require(magic == (0x10b if sample["container"] == "PE32" else 0x20b), "unexpected optional magic")
    entry_rva = struct.unpack_from("<I", data, optional + 16)[0]
    # ImageBase sits at a different optional-header offset per magic.
    base = struct.unpack_from("<I" if magic == 0x10b else "<Q", data,
                              optional + (28 if magic == 0x10b else 24))[0]
    require(entry_rva and base, "image has no entry point or image base")
    section_at = optional + struct.unpack_from("<H", data, pe_at + 20)[0]
    for index in range(section_count):
        at = section_at + 40 * index
        virtual_size, address = struct.unpack_from("<II", data, at + 8)
        size, pointer = struct.unpack_from("<II", data, at + 16)
        if address <= entry_rva < address + max(virtual_size, 1):
            return base + entry_rva, data[pointer:pointer + size]
    raise RuntimeError("entry RVA is outside every section")


def inspect_macho(binary, sample):
    data = binary.read_bytes()
    require(data[:4] in MACHO_MAGIC, "unexpected Mach-O magic")
    order, stride = MACHO_MAGIC[data[:4]]
    cputype, _subtype, filetype, command_count = struct.unpack_from(order + "IIII", data, 4)
    require(cputype == sample["header"]["macho_cputype"], "unexpected Mach-O cputype")
    require(filetype == sample["header"]["macho_filetype"], "unexpected Mach-O file type")
    offset, entry_offset, entry_address = 32 if stride == 8 else 28, None, None
    code = None
    segment = None
    text = (0, 0)
    for _ in range(command_count):
        command, size = struct.unpack_from(order + "II", data, offset)
        if command == 0x80000028:  # LC_MAIN
            entry_offset = struct.unpack_from(order + "Q", data, offset + 8)[0]
        if command == 0x5:  # LC_UNIXTHREAD: a static link has no LC_MAIN
            # ARM_THREAD_STATE keeps pc in r15, i386_THREAD_STATE in eip.
            slot = 15 if cputype == 12 else 10
            entry_address = struct.unpack_from(order + "I", data, offset + 16 + 4 * slot)[0]
        if command == (0x19 if stride == 8 else 0x1):  # LC_SEGMENT(_64)
            # Sections follow the segment command; only __text carries code. The
            # rest of the segment holds DWARF, whose paths are build-specific.
            at = offset + (72 if stride == 8 else 56)
            sections = size - (72 if stride == 8 else 56)
            address = struct.unpack_from(order + "Q" if stride == 8 else order + "I",
                                        data, offset + 24)[0]
            if address and segment is None:
                segment = address
            for _section in range(sections // (80 if stride == 8 else 68)):
                name = data[at:at + 16].split(b"\0")[0]
                section_address = struct.unpack_from(order + "Q" if stride == 8 else order + "I",
                                                     data, at + 32)[0]
                if stride == 8:
                    section_size = struct.unpack_from(order + "Q", data, at + 40)[0]
                    section_offset = struct.unpack_from(order + "I", data, at + 48)[0]
                else:
                    section_size = struct.unpack_from(order + "I", data, at + 36)[0]
                    section_offset = struct.unpack_from(order + "I", data, at + 40)[0]
                if name == b"__text" and section_size:
                    code = data[section_offset:section_offset + section_size]
                    text = (section_address, section_size)
                at += 80 if stride == 8 else 68
            if code is None:
                file_offset, file_size = struct.unpack_from(
                    order + ("QQ" if stride == 8 else "II"), data,
                    offset + (40 if stride == 8 else 32))
                if file_size:
                    code = data[file_offset:file_offset + file_size]
        offset += size
    require(code, "missing executable segment")
    if entry_address is None:
        require(entry_offset is not None, "missing entry point")
        entry_address = segment + entry_offset
    require(text[0] <= entry_address < text[0] + text[1],
            "entry point is outside the executable __text section")
    if cputype == 12:
        # A Thumb entry carries the interworking bit; functions are even.
        entry_address &= ~1
    return entry_address, code


def inspect(binary, sample):
    if sample["container"].startswith("ELF"):
        return inspect_elf(binary, sample)
    if sample["container"].startswith("PE"):
        return inspect_pe(binary, sample)
    return inspect_macho(binary, sample)


class Probe:
    """One headless invocation per check keeps the samples independent."""

    def __init__(self, tool, workdir):
        self.tool, self.workdir, self.number = tool, workdir, 0

    def project(self):
        return str(self.workdir / "probe.mint")

    def spawn(self, binary, args, project=False, edits=False):
        command = [self.tool, str(binary)]
        if project:
            named = project[2:] if isinstance(project, str) and project.startswith("__") else None
            command.extend(["--project", str(self.workdir / named) if named else self.project()])
        if edits:
            command.append("--allow-edits")
        command.extend(args)
        for attempt in range(6):
            result = subprocess.run(command, text=True, capture_output=True, timeout=90)
            # A concurrent host build replaces the shared engine dylib between
            # load and exec; dyld then aborts. That is environmental, so back
            # off briefly instead of reporting a broken sample.
            if "Library not loaded" not in result.stderr or attempt == 5:
                return result
            time.sleep(0.25 + 0.25 * attempt)
        return result

    def __call__(self, binary, *args, project=False, edits=False):
        result = self.spawn(binary, args, project, edits)
        require(result.returncode == 0,
                f"{binary.name}: {' '.join(args)} failed: {result.stderr.strip()}")
        return result.stdout

    def attempt(self, binary, *args, project=False, edits=False):
        result = self.spawn(binary, args, project, edits)
        return result.returncode, result.stdout, result.stderr

    def rejected(self, label, binary, *args, project=False, edits=False, expect="incompatible"):
        number = self.number + 1 if project else self.number
        command_project = f"reject{number}.mint"
        result = self.spawn(binary, args,
                            project=f"__{command_project}" if project else False, edits=edits)
        if project:
            self.number += 1
        require(result.returncode != 0, f"{label}: expected a rejection, got exit 0")
        require(expect in result.stderr, f"{label}: unexpected diagnostic {result.stderr.strip()}")
        return result.stderr


def listing(run, address, minimum):
    rows = [row.split("\t") for row in run("listing", hex(address)).splitlines()]
    require(len(rows) >= minimum, "listing is shorter than the checked shape")
    require(int(rows[0][0], 16) == address, "listing does not start at the function entry")
    for row in rows:
        require(len(row) >= 2, "listing row has no instruction column")
        require(INSTRUCTION.fullmatch(row[1].strip()),
                f"listing row is not decoded bytes and a mnemonic: {row[1]!r}")
    return rows


def check_load(run, sample):
    result = json.loads(run("json"))
    require((result["format"], result["arch"], result["data_byte_order"]) ==
            (sample["container"], sample["mint_arch"], sample["byte_order"]),
            "Mint reported a wrong container, architecture or byte order")


def check_cfg(run, address, size, minimum_blocks):
    rows = [list(map(int, row.split())) for row in run("cfg", hex(address)).splitlines()]
    require(rows, "empty CFG")
    edges = {block: set(targets) for block, _, _, *targets in rows}
    require(all(targets <= edges.keys() for targets in edges.values()), "dangling CFG edge")
    require(all(address <= start < address + size for _, start, *_ in rows),
            "CFG block lies outside the function body")
    require(len(edges) >= minimum_blocks, "fewer CFG blocks than the source shape has")


def check_lift(run, address):
    lines = run("ir", hex(address)).splitlines()
    require(lines and IR_HEADER.match(lines[0]), "missing or malformed IR header")
    # An unmodelled operation stays visible as a bare intrinsic.
    require(any(re.match(r"^\s+\S+ = ", line) or re.match(r"^\s+store ", line)
                or re.match(r"^\s+intrinsic ", line) for line in lines),
            "IR has no value definitions or explicit intrinsics")


def check_decompile(run, address):
    lines = run("decompile", hex(address)).splitlines()
    match = STATUS.match(lines[0]) if lines else None
    require(match, "pseudo-C does not start with a decompilation status")
    text = "\n".join(lines)
    require("{" in text and re.search(r"\breturn\b|;$", text, re.M), "missing pseudo-C body")
    if match.group(1) == "partial":
        reason = lines[1] if len(lines) > 1 else ""
        require(re.fullmatch(r"/\* partial: .+ \*/", reason),
                f"partial pseudo-C does not name its reason: {reason!r}")


def check_abi(run, address, abi):
    word = ABI_WORD[abi]
    run("edit", hex(address), "prototype", f"@{abi} {word}({word}* a, {word}* b)",
        project=True, edits=True)
    model = run("abi", hex(address), project=True)
    require(f"Calling convention: {abi};" in model, f"ABI model does not name {abi}")
    require(re.search(r"^arg 0 .*\n\s+\+0: ", model, re.M),
            f"{abi} leaves argument 0 without a storage slot")
    require(ABI_SLOT[abi] in model, f"{abi} does not place argument 0 in its declared slot")


def check_assembler(probe, binary, rows, address):
    """One exact round trip is enough: the scalar assembler is a subset."""
    attempts = 0
    for row in rows:
        match = INSTRUCTION.fullmatch(row[1].strip())
        if not match or match.group(2).startswith("db "):
            continue
        attempts += 1
        code, out, err = probe.attempt(binary, "asm-preview", hex(int(row[0], 16)),
                                       match.group(2).strip(), project=True, edits=True)
        if code == 0 and out.split() == match.group(1).split():
            return
        require(code == 0 or err.strip(), f"assembler failure without a diagnostic: {row[1]!r}")
        if attempts == 4:
            break
    raise RuntimeError("no checked instruction re-encoded to its decoded bytes")


def check_patch_export(binary, workdir, run, address, patch):
    written = [int(byte, 16) for byte in patch.split()]
    original = binary.read_bytes()
    export = workdir / (binary.stem + "-patched")
    run("edit", hex(address), "patch", patch, project=True, edits=True)
    run("export-patched", str(export), project=True, edits=True)
    require(export.is_file(), "patch export produced no file")
    exported = export.read_bytes()
    require(len(exported) == len(original), "patch export changed the file size")
    changed = [row.split("\t") for row in run("diff", str(export)).splitlines() if "\t" in row]
    require(changed and all(len(row) >= 2 for row in changed), "patch export reported no change")
    # Bytes that happen to keep their value do not appear as a change, so compare
    # the rewritten file with the source and map every difference back to the row.
    differing = [index for index in range(len(original)) if original[index] != exported[index]]
    require(len(differing) == len(changed),
            f"export changed {len(differing)} bytes but reported {len(changed)}")
    for row, offset in zip(changed, differing):
        position = int(row[0], 16) - address
        require(0 <= position < len(written), f"patch row {row[0]} is outside the patched range")
        require(int(row[1].split(" -> ")[1]) == written[position],
                f"patch row {row[0]} does not carry the new byte")
        require(exported[offset] == written[position], "exported byte does not hold the patch")
    require([int(row[0], 16) for row in changed] == sorted(int(row[0], 16) for row in changed),
            "patch rows are unordered")


def check_debug_import(run, sample, address):
    location = run("source", hex(address)).strip()
    if sample["variant"] != "debug":
        require(not location, "stripped sample unexpectedly has a source location")
        return
    require(Path(sample["source"]).name + ":" in location,
            f"lost the DWARF source location for {address:#x}")


def locate(probe, binary, sample, known):
    """Find the entry function and its three direct callees."""
    functions = json.loads(probe(binary, "json"))["functions"]
    by_entry = {function["entry"]: function for function in functions}
    by_name = {function["displayName"].removeprefix("_"): function for function in functions}
    if sample["variant"] == "debug":
        for name in sample["expect"]["functions"]:
            require(name in by_name, f"missing discovered function {name}")
            known[name] = by_name[name]["entry"]
    helper_entries = sorted(known[name] for name in sample["expect"]["functions"])
    entry = functions[0]["entry"] if sample["expect"]["entry_is_first"] else None
    callee = {function["entry"] for index in by_entry[entry]["calls"]
              for function in [functions[index]]}
    require(callee == set(helper_entries),
            f"entry does not call exactly the expected helpers: {sorted(callee)}")
    return entry, helper_entries


def check_sample(probe, workdir, binary, sample, functions, coverage):
    """functions maps the expected names to discovered entries."""
    limits = sample["limits"]
    require(binary.stat().st_size <= limits["max_file_bytes"], "sample exceeds its size limit")
    require(sha256(binary) == sample["sha256"], "binary hash does not match the manifest")
    require(sha256(ROOT / sample["source"]) == sample["source_sha256"],
            "source hash does not match the manifest")
    entry, code = inspect(binary, sample)

    def run(*args, **options):
        return probe(binary, *args, **options)

    check_load(run, sample)
    addresses = {function["entry"]: function for function in json.loads(run("json"))["functions"]}
    require(entry in addresses, "the header entry point was not discovered as a function")
    require(set(functions.values()) <= addresses.keys(), "an expected helper was not discovered")

    for name, address in functions.items():
        checked = addresses[address]
        require(checked["instructions"] > 0, f"no decoded instruction for {name}")
        if sample["strict_completeness"]:
            require(not checked["incomplete"], f"incomplete body for {name}")
        rows = listing(run, address, 3)
        check_lift(run, address)
        check_decompile(run, address)
        check_cfg(run, address, checked["size"], 2 if name in sample["expect"]["multi_block"] else 1)
        bump(coverage, ("load", "listing", "cfg", "lift", "decompile"))
        if name in sample["expect"]["abi"]:
            if sample["abi_supported"]:
                check_abi(run, address, sample["abi"])
                bump(coverage, ("typed_abi_storage",))
            check_assembler(probe, binary, rows, address)
            bump(coverage, ("assembler",))
            check_debug_import(run, sample, address)
            check_patch_export(binary, workdir, run, address, sample["header"]["patch"])
            bump(coverage, ("patch_export",))
    return entry, code


def resolve(probe, binary, sample, known):
    """Map the expected helper names to discovered addresses."""
    entry, _ = inspect(binary, sample)
    functions = json.loads(probe(binary, "json"))["functions"]
    by_address = {function["entry"]: function for function in functions}
    require(entry in by_address, "the header entry point was not discovered as a function")
    names = sample["expect"]["functions"]
    by_name = {function["displayName"].removeprefix("_"): function for function in functions}
    if sample["variant"] == "debug":
        for name in names:
            require(name in by_name, f"missing discovered function {name}")
        mapping = {name: by_name[name]["entry"] for name in names}
    elif known:
        mapping = dict(known)
    elif set(names) <= by_name.keys():
        # Mach-O keeps its symbol table, so names resolve without DWARF.
        mapping = {name: by_name[name]["entry"] for name in names}
    else:
        callees = sorted({functions[index]["entry"] for index in by_address[entry]["calls"]})
        require(len(callees) == len(names),
                f"entry has {len(callees)} callees instead of {len(names)}")
        loop = max(callees, key=lambda address: by_address[address]["blocks"])
        require(by_address[loop]["blocks"] >= 2, "no multi-block helper in the callees")
        rest = [address for address in callees if address != loop]
        mapping = {names[names.index("scope_accumulate")]: loop}
        mapping.update(dict(zip([name for name in names if name != "scope_accumulate"], rest)))
    for name, address in mapping.items():
        require(address in by_address, f"helper {name} is no longer discovered")
    return mapping


def negative(probe, directory, binary, sample, address):
    """Rejections that must stay explicit inside the qualified cells."""
    broken = directory / f"broken-{sample['file']}"
    data = bytearray(binary.read_bytes())
    data[0] = 0
    broken.write_bytes(data)
    probe.rejected("corrupted container magic", broken, "json", expect="bad-format")
    probe.rejected("patch outside the image", binary, "edit", hex(0x90000000), "patch", "90 90",
                   project=True, edits=True, expect="not mapped")
    probe.rejected("unknown mnemonic", binary, "asm-preview", hex(address), "bogus",
                   project=True, edits=True, expect="bad-format")
    foreign = ABI_FOREIGN[sample["mint_arch"]]
    probe.rejected(f"{sample['mint_arch']} rejects {foreign}", binary, "edit", hex(address),
                   "prototype", f"@{foreign} uint32_t(uint32_t* a)", project=True, edits=True,
                   expect="incompatible")


def verify(directory, tool, report=None, families=()):
    corpus = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    tools = corpus["tools"]
    samples = [sample for sample in corpus["samples"]
               if not families or sample["family"] in families]
    require(samples, "no sample selected")
    with TemporaryDirectory(prefix="mint-scope04-rebuild-") as temporary:
        rebuilt = Path(temporary)
        # Only the selected families are rebuilt; a whole-corpus rebuild on
        # every invocation would dominate the runtime of a single CTest entry.
        selected = {sample["family"] for sample in samples}
        generate(rebuilt, tools["clang"], tools["ld.lld"], tools["strip"],
                 tools.get("lld-link"), tools.get("ld64.lld"), tools.get("host_ld"), selected)
        rebuilt_manifest = json.loads((rebuilt / "manifest.json").read_text(encoding="utf-8"))
        rebuilt_digests = {sample["file"]: sample["sha256"] for sample in rebuilt_manifest["samples"]}
        for family in sorted({sample["family"] for sample in samples}):
            family_samples = [sample for sample in samples if sample["family"] == family]
            coverage, known = {}, {}
            for sample in family_samples:
                name = sample["file"]
                workdir = directory / "probe" / family / sample["variant"]
                shutil.rmtree(workdir, ignore_errors=True)
                workdir.mkdir(parents=True)
                binary = directory / name
                require(binary.is_file(), f"missing sample {name}")
                if sample["container"].startswith("Mach-O"):
                    # A Mach-O image embeds the linked object path in its symbol
                    # table, so it is compared by entry point and code bytes.
                    entry, code = inspect(binary, sample)
                    require((entry, code) == inspect(rebuilt / name, sample),
                            "rebuild changed the entry point or executable code")
                else:
                    require(sha256(binary) == rebuilt_digests[name], "rebuild checksum mismatch")
                try:
                    mapping = resolve(Probe(tool, workdir), binary, sample, known)
                    if sample["variant"] == "debug":
                        known = mapping
                    check_sample(Probe(tool, workdir), workdir, binary, sample, mapping, coverage)
                except (RuntimeError, ValueError, KeyError) as error:
                    raise RuntimeError(f"{name}: {error}") from error
                print(f"Qualified {name} ({sha256(binary)})")
            workdir = directory / "probe" / family / "negative"
            shutil.rmtree(workdir, ignore_errors=True)
            workdir.mkdir(parents=True)
            sample = family_samples[0]
            negative(Probe(tool, workdir), workdir, directory / sample["file"], sample,
                     min(mapping.values()))
            if report:
                write_report(report / sample["profile"], family_samples, coverage)
            print(f"Rejected the negative set for {family}")
    return len(samples)


def write_report(directory, samples, coverage):
    directory.mkdir(parents=True, exist_ok=True)
    sample = samples[0]
    versions = sample["toolchain_versions"]
    lines = [f"# {sample['profile']} qualification", "",
             "Generated by `quality/corpus/scope04_verify.py` from the secondary-profile corpus.", "",
             f"- Run date: {datetime.date.today().isoformat()}",
             f"- Container: {sample['container']} ({sample['byte_order']}-endian), "
             f"{sample['mint_arch']}",
             f"- Declared ABI: {sample['abi']}"
             + ("" if sample["abi_supported"] else " (no explicit convention in the ABI model)"),
             f"- Samples: {len(samples)} ({', '.join(sorted({s['variant'] for s in samples}))})",
             f"- Target: {sample['target']}",
             f"- clang: `{versions['clang']}`",
             f"- linker: `{versions['ld.lld']}` or `{versions.get('ld64.lld', 'n/a')}`",
             f"- Rejections: corrupted container, patch outside the image, unknown mnemonic, "
             f"foreign calling convention", "",
             f"**Verdict:** {VERDICT.get(sample['profile'], DEFAULT_VERDICT)}", "",
             "Every sample is rebuilt in a separate directory and compared before it is analysed.",
             "ELF families compare whole-file digests; a Mach-O image also embeds the object path "
             "in its symbol table, so those families compare the entry point and the executable "
             "segment instead.", "", "| Operation | Checked samples |", "| --- | --- |"]
    lines.extend(f"| {operation} | {coverage.get(operation, 0)} |" for operation in OPERATIONS)
    lines.extend(["", "## Qualified inputs", "", "| File | Variant | SHA-256 |", "| --- | --- | --- |"])
    lines.extend(f"| {s['file']} | {s['variant']} | `{s['sha256']}` |" for s in samples)
    lines.extend(["", "## Limits", "", f"- {sample['provenance_note']}",
                  f"- compiler flags: `{' '.join(sample['compiler_flags'])}`",
                  f"- link flags: `{' '.join(sample['link_flags']) or 'none'}`",
                  "- one source program, no libc, no host execution; the analyzer only reads files",
                  ""])
    (directory / "report.md").write_text("\n".join(lines), encoding="utf-8")
    (directory / "results.json").write_text(json.dumps({
        "profile": sample["profile"], "operations": {name: coverage.get(name, 0)
                                                     for name in OPERATIONS},
        "samples": len(samples), "sha256": [s["sha256"] for s in samples]}, indent=2) + "\n",
        encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=lambda path: Path(path).resolve())
    parser.add_argument("--headless", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--report", type=lambda path: Path(path).resolve())
    parser.add_argument("--family", action="append", default=[])
    add_build_arguments(parser)
    arguments = parser.parse_args()
    try:
        count = verify(arguments.directory, arguments.headless, arguments.report, arguments.family)
    except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"{error}\n")
    print(f"Qualified {count} samples.")
