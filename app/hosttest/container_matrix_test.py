#!/usr/bin/env python3
"""What the loaders record about ELF, PE and Mach-O images against the LLVM readers (FMT-02, FMT-03, FMT-04, MEM-03).

usage: container_matrix_test.py facts_tool clang fixture [filter]
       container_matrix_test.py damage_tool clang fixture --damage

Each image is built from one source with a different linker mode. Every fact the reference tool lists has to be
in Mint's list with the same address, kind, name and value, and Mint may not list more. Nothing is executed.
"""
import json
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path


def run(*command, check=True):
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=120, check=False)
    if check and result.returncode:
        raise RuntimeError(f"{Path(str(command[0])).name}: exit {result.returncode}\n{result.stdout[-1000:]}{result.stderr[-3000:]}")
    return result.stdout


class Facts:
    def __init__(self, tool, image, *slice_name):
        self.rows = [line.split("\t") for line in run(tool, image, *slice_name).splitlines()]

    def all(self, kind):
        return [row[1:] for row in self.rows if row[0] == kind]


class Check:
    def __init__(self, name):
        self.name, self.errors, self.count = name, [], 0

    def same(self, what, mint, reference):
        """Multisets of facts, both directions."""
        have, want = Counter(mint), Counter(reference)
        self.count += sum(want.values())
        for label, difference in (("missing", want - have), ("not in the file", have - want)):
            if difference:
                shown = ", ".join(str(tuple(hex(v) if isinstance(v, int) else v for v in item) if isinstance(item, tuple) else item) for item in list(difference)[:4])
                self.errors.append(f"{self.name}: {what}: {sum(difference.values())} {label}: {shown}")

    def that(self, what, holds):
        self.count += 1
        if not holds:
            self.errors.append(f"{self.name}: {what}")


# ---------------------------------------------------------------------------------------------------- ELF
ELF_TARGETS = {
    "aarch64": "aarch64-linux-android29", "x86_64": "x86_64-linux-android29", "arm": "armv7a-linux-androideabi29",
    "x86_32": "i686-linux-android29", "riscv64": "riscv64-linux-android35",
}
ELF_MODES = {
    "shared": ["-fPIC", "-shared"],
    "bti": ["-fPIC", "-shared", "-Wl,-z,force-bti,-z,pac-plt"],
    "now": ["-fPIC", "-shared", "-Wl,-z,now"],
    "relr": ["-fPIC", "-shared", "-Wl,--pack-dyn-relocs=relr"],
    "android": ["-fPIC", "-shared", "-Wl,--pack-dyn-relocs=android"],
    "packed": ["-fPIC", "-shared", "-Wl,--pack-dyn-relocs=android+relr"],
    "gc": ["-fPIC", "-shared", "-ffunction-sections", "-Wl,--gc-sections,--icf=all,-z,separate-code"],
    "gnu2": ["-fPIC", "-shared", "-Wl,--hash-style=gnu,--no-rosegment"],
    "lto": ["-fPIC", "-shared", "-flto"],
    "pie": ["-fPIE", "-pie"],
    "fixed": ["-fno-pic", "-no-pie"],
}
# Relocations that store the address of something in the image: relative, absolute, GOT and PLT slots.
RELATIVE = {"aarch64": {1027}, "x86_64": {8}, "arm": {23}, "x86_32": {8}, "riscv64": {3}}
SYMBOLIC = {"aarch64": {257, 1025, 1026}, "x86_64": {1, 6, 7}, "arm": {2, 21, 22}, "x86_32": {1, 6, 7}, "riscv64": {2, 5}}


def elf_word(image, address, wide):
    data = image.read_bytes()
    layout = ("<Q", 32, 54, "<IIQQQQQQ", (0, 2, 3, 5)) if wide else ("<I", 28, 42, "<IIIIIIII", (0, 1, 2, 4))
    offset = struct.unpack_from(layout[0], data, layout[1])[0]
    size, count = struct.unpack_from("<HH", data, layout[2])
    for index in range(count):
        header = struct.unpack_from(layout[3], data, offset + index * size)
        kind, start, base, length = (header[i] for i in layout[4])
        if kind == 1 and base <= address < base + length:
            return struct.unpack_from(layout[0], data, start + address - base)[0]
    return 0


def check_elf(check, facts, image, arch, bin_dir, original):
    """`original` still has its section table when `image` lost it; both hold the same bytes."""
    wide = arch not in ("arm", "x86_32")
    mask = (1 << (64 if wide else 32)) - 1
    known = json.loads(run(bin_dir / "llvm-readobj", "--elf-output-style=JSON", "-r", "--dyn-syms", "--needed-libs", "--symbols", "--version-info", original))[0]
    for table in known.get("DynamicSymbols", []) + known.get("Symbols", []):
        table["Symbol"]["Name"]["Name"] = table["Symbol"]["Name"]["Name"].split("@")[0]
    check.same("needed library", [row[0] for row in facts.all("needed")], known.get("NeededLibraries", []))
    symbols = [entry["Symbol"] for entry in known.get("DynamicSymbols", [])]
    named = [s for s in symbols if s["Name"]["Name"]]
    check.same("dynamic symbol", [(row[4], int(row[0], 16), row[1]) for row in facts.all("symbol") if row[3] == "dynamic" and row[4]],
               [(s["Name"]["Name"], s["Value"], "undefined" if s["Section"]["Value"] == 0 else "defined") for s in named])
    values = {s["Name"]["Name"]: s["Value"] for s in named if s["Section"]["Value"]}
    thread = {s["Name"]["Name"] for s in named if s["Type"]["Name"] == "TLS"}
    expected, pointers = [], {}
    for section in known.get("Relocations", []):
        for entry in section["Relocs"]:
            item = entry["Relocation"]
            offset, kind = item["Offset"], item["Type"]["Value"]
            name = "" if item["Symbol"]["Name"] == "-" else item["Symbol"]["Name"].split("@")[0]
            # REL and RELR keep the addend in the slot. The reader prints 0 for it when the table is packed.
            stored = not wide or "Addend" not in item
            addend = elf_word(original, offset, wide) if stored else item["Addend"] & mask
            expected.append((offset, kind, name))
            if kind in RELATIVE[arch]:
                pointers[offset] = addend
            elif kind in SYMBOLIC[arch] and name in values and name not in thread:
                # A PLT slot holds the address of its resolver stub until then, not an addend.
                pointers[offset] = values[name] + (0 if stored and kind in (7, 21, 22, 6) else addend) & mask
            else:
                pointers[offset] = None
    rows = facts.all("relocation")
    check.same("relocation", [(int(r[0], 16), int(r[1], 16), r[4]) for r in rows], expected)
    check.same("pointer in a relocated slot", [(int(r[0], 16), "none" if r[5] == "-" else int(r[5], 16)) for r in rows],
               [(at, "none" if value is None else value) for at, value in ((o, pointers[o]) for o, _, _ in expected)])
    providers = {}
    for need in known.get("VersionRequirements", []):
        for entry in need["Dependency"]["Entries"]:
            providers[entry["Entry"]["Index"]] = (need["Dependency"]["FileName"], entry["Entry"]["Name"])
    bound = {}
    for entry in known.get("VersionSymbols", []):
        name, index = entry["Symbol"]["Name"].split("@")[0], entry["Symbol"]["Version"] & 0x7FFF
        bound[name] = providers.get(index, ("", ""))
    undefined = {s["Name"]["Name"] for s in named if s["Section"]["Value"] == 0}
    lazy = {"aarch64": {1025, 1026}, "x86_64": {6, 7}, "arm": {21, 22}, "x86_32": {6, 7}, "riscv64": {5}}[arch]
    imports = []
    for section in known.get("Relocations", []):
        for entry in section["Relocs"]:
            item = entry["Relocation"]
            name, kind = item["Symbol"]["Name"].split("@")[0], item["Type"]["Value"]
            inside = 0 if not wide and kind in lazy else item["Addend"] if wide and "Addend" in item else elf_word(original, item["Offset"], wide)
            if name in undefined and kind in SYMBOLIC[arch] and not inside:
                imports.append((item["Offset"], *bound.get(name, ("", "")), name))
    check.that("no versioned import in the reference", {item[1:3] for item in imports} >= {("libimported.so", "MATRIX_1.0"), ("libimported.so", "MATRIX_2.0")})
    check.same("import provider and version", [(int(r[0], 16), *r[1:]) for r in facts.all("import")], imports)
    check.same("import behind a stub", [(r[0], r[2]) for r in facts.all("callee")], [(r[0], r[1]) for r in facts.all("stub") if r[1] in undefined])
    listing = run(bin_dir / "llvm-objdump", "-d", original)
    stubs = [(int(r[0], 16), r[1]) for r in facts.all("stub")]
    if arch in ("arm", "riscv64"):
        # The reference disassembler does not label these stubs. The source says which function calls what.
        named_at, plt = dict(stubs), {row[0] for row in stubs}
        for function, callee in (("exported_other", "imported_first"), ("calls_weak", "maybe_missing")):
            body = re.search(rf"(?ms)^[0-9a-f]+ <{function}>:$(.*?)^$", listing).group(1)
            called = {int(t, 16) for t in re.findall(r"0x([0-9a-f]+) <", body)} & plt
            check.same(f"PLT stub called by {function}", {named_at[t] for t in called}, {callee})
        check.same("PLT stub name", [name for _, name in stubs], {r[4] for r in facts.all("relocation") if int(r[1], 16) == {"arm": 22, "riscv64": 5}[arch]})
    else:
        check.same("PLT stub", stubs, [(int(a, 16), n) for a, n in re.findall(r"(?m)^([0-9a-f]+) <([^>]+)@plt>:$", listing)])
    if arch == "arm":
        # Android ARM has EHABI tables. They do not say whether a function is ARM or Thumb, so no root comes from them.
        check.that("a root without a known instruction set", not facts.all("root"))
        return
    frames = re.findall(r"FDE cie=\w+ pc=([0-9a-f]+)\.\.\.([0-9a-f]+)", run(bin_dir / "llvm-dwarfdump", "--eh-frame", original))
    check.same("unwind range", [(int(r[0], 16), int(r[1], 16)) for r in facts.all("frame")], [(int(a, 16), int(b, 16)) for a, b in frames])
    check.same("unwind root", {int(r[0], 16) for r in facts.all("root")}, {int(a, 16) for a, _ in frames})
    names = {s["Symbol"]["Name"]["Name"]: s["Symbol"]["Value"] for s in known.get("Symbols", [])}
    odd = ~1 if arch == "arm" else ~0
    check.same("initializer", [int(row[0], 16) & odd for row in facts.all("init")], [names["start_first"] & odd, names["start_second"] & odd])
    check.same("finalizer", [int(row[0], 16) & odd for row in facts.all("fini")], [names["finish"] & odd])


def elf_images(clang, fixture, directory):
    bin_dir = clang.parent
    for arch, target in ELF_TARGETS.items():
        for mode, options in ELF_MODES.items():
            if mode == "bti" and arch != "aarch64":
                continue
            image = directory / f"elf-{arch}-{mode}.so"
            link = ["-Wl,-soname,libmatrix.so"] if "-shared" in options else []
            helper = directory / f"libimported-{arch}.so"
            if not helper.exists():
                versions = directory / "imported.map"
                versions.write_text("MATRIX_1.0 { global: imported_first; };\nMATRIX_2.0 { global: imported_second; } MATRIX_1.0;\n")
                run(clang, f"--target={target}", "-shared", "-nostdlib", "-fPIC", "-fuse-ld=lld", "-Wl,-soname,libimported.so", f"-Wl,--version-script={versions}", "-x", "c", "-o", helper,
                    fixture.with_name("container_matrix_imports.c"))
            run(clang, f"--target={target}", "-O1", "-g", "-fasynchronous-unwind-tables", *options, "-nostdlib", "-fuse-ld=lld", "-Wl,--unresolved-symbols=ignore-all", *link, fixture, helper, "-o", image)
            stripped = image.with_suffix(".stripped")
            run(bin_dir / "llvm-strip", "--strip-all", image, "-o", stripped)
            bare = image.with_suffix(".bare")
            run(bin_dir / "llvm-objcopy", "--strip-sections", image, bare)
            yield arch, mode, image, stripped, bare


def elf(tool, clang, fixture, directory, wanted):
    checks = []
    for arch, mode, image, stripped, bare in elf_images(clang, fixture, directory):
        for label, path in ((mode, image), (f"{mode}-stripped", stripped), (f"{mode}-sectionless", bare)):
            name = f"elf-{arch}-{label}"
            if wanted not in name:
                continue
            check, facts = Check(name), Facts(tool, path)
            check.that(f"rejected: {facts.rows[0]}", facts.rows and facts.rows[0][0] == "image")
            if not check.errors:
                check_elf(check, facts, path, arch, clang.parent, image)
            checks.append(check)
    return checks


# ---------------------------------------------------------------------------------------------------- PE
PE_TARGETS = {"x86_64": ("x64", 8), "aarch64": ("arm64", 8), "i686": ("x86", 4)}
PE_MODES = {
    "dll": ["/dll", "/entry:start"],
    "fixed": ["/dll", "/entry:start", "/fixed", "/base:0x10000000"],
    "merged": ["/dll", "/entry:start", "/merge:.rdata=.text", "/opt:ref,icf"],
    "exe": ["/entry:start", "/subsystem:console", "/fixed:no"],
}


def pe_words(image):
    """Reads the image by RVA through its section table."""
    data = image.read_bytes()
    header = struct.unpack_from("<I", data, 60)[0] + 4
    count, optional = struct.unpack_from("<H", data, header + 2)[0], struct.unpack_from("<H", data, header + 16)[0]
    wide = struct.unpack_from("<H", data, header + 20)[0] == 0x20B
    base = struct.unpack_from("<Q" if wide else "<I", data, header + 20 + (24 if wide else 28))[0]
    sections = [struct.unpack_from("<IIII", data, header + 20 + optional + i * 40 + 8) for i in range(count)]

    def read(rva, layout):
        for _, start, size, raw in sections:
            if start <= rva < start + size:
                return struct.unpack_from(layout, data, raw + rva - start)[0]
        return 0
    return base, read


def check_pe(check, facts, image, arch, width, bin_dir):
    text = run(bin_dir / "llvm-readobj", "--file-headers", "--coff-imports", "--coff-exports", "--coff-basereloc", "--coff-tls-directory", "--coff-debug-directory", "--unwind", image)
    base, read = pe_words(image)
    pointer = "<Q" if width == 8 else "<I"
    libraries, slots = [], []
    for block in re.findall(r"(?ms)^Import \{$(.*?)^\}$", text):
        library = re.search(r"Name: (.*)", block).group(1)
        table = int(re.search(r"ImportAddressTableRVA: 0x(\w+)", block).group(1), 16)
        libraries.append(library)
        slots += [(base + table + i * width, "80000001", f"{library}!{name or 'ordinal_' + number}")
                  for i, (name, number) in enumerate(re.findall(r"Symbol: (\S*) \((\d+)\)", block))]
    for block in re.findall(r"(?ms)^DelayImport \{$(.*?)^\}$", text):
        library = re.search(r"Name: (.*)", block).group(1)
        table = int(re.search(r"ImportAddressTable: 0x(\w+)", block).group(1), 16)
        libraries.append(library)
        slots += [(base + table + i * width, "80000002", f"{library}!{name or 'ordinal_' + number}")
                  for i, (name, number) in enumerate(re.findall(r"Symbol: (\S*) \((\d+)\)", block))]
    check.that("no delay import in the reference", any(kind == "80000002" for _, kind, _ in slots))
    check.same("needed library", [row[0] for row in facts.all("needed")], libraries)
    rows = facts.all("relocation")
    check.same("import slot", [(int(r[0], 16), r[1], r[4]) for r in rows if r[4]], slots)
    check.same("import slot with a made-up target", [r[4] for r in rows if r[4] and r[5] != "-"], [])
    check.same("import provider", [(int(r[0], 16), f"{r[1]}!{r[3]}") for r in facts.all("import")], [(at, name) for at, _, name in slots])
    check.same("import symbol", [row[4] for row in facts.all("symbol") if row[1] == "undefined" and "!" in row[4]], [name for _, _, name in slots])
    kinds = {"DIR64": 0x8000010A, "HIGHLOW": 0x80000103}
    fixups = [(base + int(at, 16), kinds[kind]) for kind, at in re.findall(r"Type: (DIR64|HIGHLOW)\s+Address: 0x(\w+)", text)]
    check.same("base relocation", [(int(r[0], 16), int(r[1], 16)) for r in rows if not r[4]], fixups)
    imported = {at for at, _, _ in slots}
    check.same("pointer in a relocated slot", [(int(r[0], 16), r[5]) for r in rows if not r[4]],
               [(at, "-" if at in imported or not read(at - base, pointer) else f"{read(at - base, pointer):x}") for at, _ in fixups])
    exports, forwarders = [], []
    for ordinal, name, kind, value in re.findall(r"Export \{\s+Ordinal: (\d+)\s+Name: (.*)\n\s+(RVA|ForwardedTo): (\S+)", text):
        name = name.strip() or f"export_ordinal_{ordinal}"
        exports.append((name, base + int(value, 16) if kind == "RVA" else 0, "defined" if kind == "RVA" else "undefined"))
        if kind == "ForwardedTo":
            forwarders.append((name, value))
    check.same("export", [(r[4], int(r[0], 16), r[1]) for r in facts.all("symbol") if r[3] == "dynamic" and "!" not in r[4]], exports)
    check.same("export forwarder", [tuple(row) for row in facts.all("forwarder")], forwarders)
    callbacks, at = [], int(re.search(r"AddressOfCallBacks: 0x(\w+)", text).group(1), 16) - base
    while read(at, pointer):
        callbacks.append(read(at, pointer))
        at += width
    check.same("TLS callback", [int(r[0], 16) for r in facts.all("symbol") if r[4].startswith("tls_callback_")], callbacks)
    identity = re.findall(r"PDBGUID: \((.*?)\)\s+PDBAge: (\d+)\s+PDBFileName: (.*)", text)
    check.same("CodeView identity", [tuple(row) for row in facts.all("codeview")], [(guid.replace(" ", "").lower(), f"{int(age):x}", path.strip()) for guid, age, path in identity])
    ranges = []
    if arch == "x86_64":
        for block in re.split(r"RuntimeFunction \{", text)[1:]:
            start, end = (int(re.search(rf"{key}: \(0x(\w+)\)", block).group(1), 16) for key in ("StartAddress", "EndAddress"))
            handler = re.search(r"Handler: \(0x(\w+)\)", block)
            ranges.append((start, end, "valid", int(handler.group(1), 16) if handler else 0))
    elif arch == "aarch64":
        for block in re.split(r"RuntimeFunction \{", text)[1:]:
            start = int(re.search(r"Function: 0x(\w+)", block).group(1), 16)
            handler = re.search(r"Routine: 0x(\w+)", block)
            ranges.append((start, start + int(re.search(r"FunctionLength: (\d+)", block).group(1)), "valid", int(handler.group(1), 16) if handler else 0))
    check.that("too few unwind entries for the comparison", arch == "i686" or (len(ranges) >= 8 and any(r[3] for r in ranges)))
    check.same("runtime function", [(int(r[0], 16), int(r[1], 16), r[3], int(r[4], 16)) for r in facts.all("range")], ranges)
    check.same("unexpected warning", [row[0] for row in facts.all("warning") if not row[0].startswith("PE analysis uses preferred VAs")], [])
    entry = int(re.search(r"AddressOfEntryPoint: 0x(\w+)", text).group(1), 16)
    check.same("entry point", [int(facts.all("image")[0][2], 16)], [base + entry])


def pe_images(clang, fixture, directory, wanted):
    bin_dir = clang.parent
    for arch, (machine, width) in PE_TARGETS.items():
        def compiled(name, *options):
            output = directory / f"pe-{arch}-{name}.obj"
            run(clang, f"--target={arch}-pc-windows-msvc", "-O1", "-g", "-gcodeview", "-ffreestanding", "-funwind-tables", "-w", *options, "-c", fixture.with_name(f"{name}.c"), "-o", output)
            return output
        libraries = []
        for name, source in (("imported", "container_matrix_imports"), ("delayed", "container_matrix_delayed")):
            libraries.append(directory / f"{name}-{arch}.lib")
            run(bin_dir / "lld-link", "/dll", "/noentry", "/nodefaultlib", f"/out:{directory / (name + '.dll')}", f"/implib:{libraries[-1]}", compiled(source))
        definition = directory / "numbers.def"
        definition.write_text("LIBRARY numbers.dll\nEXPORTS\n numbered @7 NONAME\n")
        libraries.append(directory / f"numbers-{arch}.lib")
        run(bin_dir / "llvm-lib", f"/machine:{machine}", f"/def:{definition}", f"/out:{libraries[-1]}")
        objects = [compiled("container_matrix"), compiled("container_matrix_windows")]
        for mode, options in PE_MODES.items():
            name = f"pe-{arch}-{mode}"
            if wanted not in name or (arch == "aarch64" and mode == "fixed"):
                continue
            image = directory / f"{name}.dll"
            run(bin_dir / "lld-link", *options, "/nodefaultlib", "/debug", f"/out:{image}", "/export:forwarded=KERNEL32.Sleep", "/export:by_number=NTDLL.#8",
                "/export:hidden=unnamed_export,@40,NONAME", "/delayload:delayed.dll", *objects, *libraries)
            yield name, arch, width, image


def check_large_headers(check, tool, facts, image):
    """The same file with a SizeOfHeaders that reaches into its first section (BLK-22). Windows opens it as well."""
    data = bytearray(image.read_bytes())
    struct.pack_into("<I", data, struct.unpack_from("<I", data, 60)[0] + 24 + 60, 0x1000)
    copy = image.with_name(f"{image.stem}-headers.dll")
    copy.write_bytes(data)
    changed = Facts(tool, copy)
    reported = [row for row in changed.rows if row[0] == "warning" and row[1].startswith("PE SizeOfHeaders reaches into")]
    check.that("large headers without a warning", len(reported) == 1)
    headers = [rows.all("segment")[0][0] for rows in (facts, changed)]
    kept = [[tuple(row) for row in rows if row not in reported and row[:2] != ["segment", start]] for rows, start in ((changed.rows, headers[1]), (facts.rows, headers[0]))]
    check.same("fact with large headers", *kept)


def pe(tool, clang, fixture, directory, wanted):
    checks = []
    for name, arch, width, image in pe_images(clang, fixture, directory, wanted):
        check, facts = Check(name), Facts(tool, image)
        check.that(f"rejected: {facts.rows[0]}", facts.rows[0][0] == "image")
        if not check.errors:
            check_pe(check, facts, image, arch, width, clang.parent)
            check_large_headers(check, tool, facts, image)
        checks.append(check)
    return checks


# ------------------------------------------------------------------------------------------------ Mach-O
MACHO_MODES = {
    "chained": ("macos", "12", ["-dylib", "-fixup_chains"]),
    "classic": ("macos", "11", ["-dylib", "-no_fixup_chains"]),
    "old": ("macos", "10.13", ["-dylib", "-no_fixup_chains", "-no_data_const"]),
    "now": ("macos", "11", ["-dylib", "-no_fixup_chains", "-bind_at_load", "-dead_strip"]),
    "program": ("macos", "12", ["-execute", "-e", "_main", "-fixup_chains", "-export_dynamic"]),
    "ios": ("ios", "15", ["-dylib", "-fixup_chains", "-dead_strip"]),
}


def macho_words(image):
    data = image.read_bytes()
    segments, at = [], 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        command, size = struct.unpack_from("<II", data, at)
        if command == 0x19:
            address, _, offset, length = struct.unpack_from("<QQQQ", data, at + 24)
            segments.append((data[at + 8:at + 24].rstrip(b"\0").decode(), address, offset, length))
        at += size

    def read(address):
        for _, start, offset, length in segments:
            if start <= address < start + length:
                return struct.unpack_from("<Q", data, offset + address - start)[0]
        return 0
    return next(start for name, start, _, _ in segments if name == "__TEXT"), read


def check_macho(check, facts, image, chained, bin_dir):
    base, read = macho_words(image)
    dump = lambda *options: run(bin_dir / "llvm-objdump", "--macho", *options, image)
    libraries = re.findall(r"(?m)^\t(\S+) \(compat", dump("--dylibs-used"))
    if facts.all("image")[0][2] == "0":
        libraries = libraries[1:]  # A library lists itself first.
    check.same("needed library", [row[0] for row in facts.all("needed")], libraries)
    expected = []
    if chained:
        for at, kind, rest in re.findall(r"(?m)^\S+\s+\S+\s+0x(\w+)\s+0x\w+ (bind|rebase)\s+(.*)$", dump("--dyld-info")):
            fields = rest.split()
            if kind == "bind":
                expected.append((int(at, 16), "bind", next(f for f in fields[2:] if f.startswith("_") or f == "dyld_stub_binder"), int(fields[0], 16)))
            else:
                expected.append((int(at, 16), "rebase", "", int(fields[-1], 16)))
    else:
        for at in re.findall(r"(?m)^\S+\s+\S+\s+0x(\w+)\s+pointer$", dump("--rebase")):
            expected.append((int(at, 16), "rebase", "", read(int(at, 16))))
        for option in ("--bind", "--weak-bind"):
            for at, addend, name in re.findall(r"(?m)^\S+\s+\S+\s+0x(\w+)\s+pointer\s+(-?\d+)\s+(?:\S+\s+)?(\S+)(?: \(weak_import\))?$", dump(option)):
                expected.append((int(at, 16), "bind", name, int(addend)))
        for at, name in re.findall(r"(?m)^\S+\s+\S+\s+0x(\w+)\s+\S+\s+(\S+)$", dump("--lazy-bind")):
            expected.append((int(at, 16), "bind", name, 0))
    check.that("no fixups in the reference", len(expected) > 20)
    providers = {}
    if chained:
        bindings = [(at, name, library) for at, addend, library, name in re.findall(r"(?m)^\S+\s+\S+\s+0x(\w+)\s+0x\w+ bind\s+0x(\w+)\s+(\S+)\s+(\S+)", dump("--dyld-info")) if int(addend, 16) == 0]
    else:
        bindings = [(at, name, library) for at, addend, library, name in re.findall(r"(?m)^\S+\s+\S+\s+0x(\w+)\s+pointer\s+(-?\d+)\s+(\S+)\s+(_?\w\S*)", dump("--bind")) if addend == "0"]
        bindings += [(at, name, "") for at, addend, name in re.findall(r"(?m)^\S+\s+\S+\s+0x(\w+)\s+pointer\s+(-?\d+)\s+(\S+)$", dump("--weak-bind")) if addend == "0"]
        bindings += [(at, name, library) for at, library, name in re.findall(r"(?m)^\S+\s+\S+\s+0x(\w+)\s+(\S+)\s+(\S+)$", dump("--lazy-bind"))]
    for at, name, library in bindings:
        providers.setdefault(int(at, 16), set()).add((library if library.startswith("lib") else "", name))
    check.same("import provider", [(int(r[0], 16), Path(r[1]).stem if r[1] else "", r[3]) for r in facts.all("import")],
               [(at, *next(iter(known))) for at, known in providers.items() if len(known) == 1])
    check.that("no bound library in the reference", any(library for known in providers.values() for library, _ in known))
    rows = facts.all("relocation")
    check.same("fixup", [(int(r[0], 16), r[2], r[4], int(r[3], 16)) for r in rows], expected)
    defined = {r[4]: int(r[0], 16) for r in facts.all("symbol") if r[1] == "defined"}
    bound = {at: name for at, kind, name, _ in expected if kind == "bind"}
    for row in rows:
        at = int(row[0], 16)
        if row[2] == "rebase" and at not in bound:
            check.that(f"pointer at {at:x} is {row[5]}", row[5] == row[3])
        elif at in bound:
            check.that(f"bound pointer at {at:x} is {row[5]}", row[5] == "-" or bound[at] in defined)
    exports = [(name, base * (int(at, 16) < base) + int(at, 16)) for at, name in re.findall(r"(?m)^0x(\w+)\s+(\S+)", dump("--exports-trie"))]
    check.that("no exports in the reference", len(exports) > 5)
    dynamic = {(r[4], int(r[0], 16)) for r in facts.all("symbol") if r[3] == "dynamic" and r[1] == "defined"}
    check.that(f"missing exports: {set(exports) - dynamic}", not set(exports) - dynamic)
    names = {(n, int(a, 16)) for a, n in re.findall(r"(?m)^([0-9a-f]+) .{7} \S+ (?:\S+ )*?(_\S+)$", run(bin_dir / "llvm-objdump", "--syms", image))}
    check.that(f"exports not in the file: {dynamic - set(exports) - names}", not dynamic - set(exports) - names)
    starts = {int(at, 16) for at in re.findall(r"(?m)^([0-9a-f]+)$", dump("--function-starts"))}
    check.same("function start", {int(r[0], 16) for r in facts.all("symbol") if r[4].startswith("macho_function_")}, starts)
    block = re.search(r"(?ms)^Indirect symbols for \(__TEXT,__stubs\).*?\n(.*?)(?=^Indirect|\Z)", dump("--indirect-symbols"))
    check.same("stub", [(int(r[0], 16), r[1]) for r in facts.all("stub")], [(int(a, 16), n) for a, n in re.findall(r"(?m)^0x(\w+)\s+\d+ (\S+)$", block.group(1))])
    unwind = dump("--unwind-info")
    rows = [(base + int(at, 16), int(encoding, 16)) for at, encoding in re.findall(r"(?m)^      \[\d+\]: function offset=0x(\w+), encoding(?:\[\d+\])?=0x(\w+)", unwind)]
    limit = base + int(re.findall(r"(?m)^    \[\d+\]: function offset=0x(\w+), 2nd level page offset=0x00000000", unwind)[-1], 16)
    ends = [start for start, _ in rows[1:]] + [limit]
    check.same("compact unwind range", [(int(r[0], 16), int(r[1], 16)) for r in facts.all("range")], [(start, end) for (start, _), end in zip(rows, ends)])
    frames = re.findall(r"FDE cie=\w+ pc=([0-9a-f]+)\.\.\.([0-9a-f]+)", run(bin_dir / "llvm-dwarfdump", "--eh-frame", image))
    check.same("DWARF unwind range", [(int(r[0], 16), int(r[1], 16)) for r in facts.all("frame")], [(int(a, 16), int(b, 16)) for a, b in frames])
    check.same("unexpected warning", [row[0] for row in facts.all("warning") if not row[0].startswith("Universal Mach-O: selected")], [])


def macho_images(clang, fixture, directory):
    """Per mode: the images by architecture and the one that holds both."""
    bin_dir = clang.parent
    for mode, (platform, version, options) in MACHO_MODES.items():
        slices = {}
        for arch in ("arm64", "x86_64"):
            if platform == "ios" and arch == "x86_64":
                continue
            target = f"--target={arch}-apple-{platform}{version}"
            helper, common = directory / f"libimported-{mode}-{arch}.dylib", ["-arch", arch, "-platform_version", platform, version, version, "-undefined", "dynamic_lookup"]
            objects = {}
            for name in ("container_matrix_imports", "container_matrix"):
                objects[name] = directory / f"macho-{mode}-{arch}-{name}.o"
                run(clang, target, "-O1", "-g", "-w", "-fexceptions", "-fasynchronous-unwind-tables", "-c", fixture.with_name(f"{name}.c"), "-o", objects[name])
            run(bin_dir / "ld64.lld", "-dylib", *common, "-install_name", "/usr/lib/libimported.dylib", "-o", helper, objects["container_matrix_imports"])
            image = directory / f"macho-{mode}-{arch}"
            name = [] if "-execute" in options else ["-install_name", "@rpath/libmatrix.dylib"]
            run(bin_dir / "ld64.lld", *options, *common, *name, "-o", image, objects["container_matrix"], helper)
            slices[arch] = image
        both = directory / f"macho-{mode}-universal" if len(slices) == 2 else None
        if both:
            run(bin_dir / "llvm-lipo", "-create", *slices.values(), "-output", both)
        yield mode, "-fixup_chains" in options, slices, both


def macho(tool, clang, fixture, directory, wanted):
    checks, bin_dir = [], clang.parent
    if wanted and "macho" not in wanted:
        return checks
    for mode, chained, slices, both in macho_images(clang, fixture, directory):
        for arch, image in slices.items():
            stripped = image.with_suffix(".stripped")
            run(bin_dir / "llvm-strip", "-x", image, "-o", stripped)
            for label, path in (("", image), ("-stripped", stripped)):
                check, facts = Check(f"macho-{arch}-{mode}{label}"), Facts(tool, path)
                check.that(f"rejected: {facts.rows[0]}", facts.rows[0][0] == "image")
                if not check.errors:
                    check_macho(check, facts, path, chained, bin_dir)
                checks.append(check)
        if both:
            for arch, thin in slices.items():
                # The chosen slice is the thin image, no more and no less.
                check = Check(f"macho-{mode}-universal-{arch}")
                chosen, alone = Facts(tool, both, arch), Facts(tool, thin)
                check.same("fact of the slice", ["\t".join(row) for row in chosen.rows if not row[1].startswith("Universal Mach-O")], ["\t".join(row) for row in alone.rows])
                checks.append(check)
    return checks


FAMILIES = (elf, pe, macho)


def damaged(tool, clang, fixture, directory):
    """One image of every container and unwind format for mint_optional_metadata_test (FMT-06)."""
    shared = ["-O1", "-g", "-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld", "-fexceptions", "-fasynchronous-unwind-tables", "-Wl,--unresolved-symbols=ignore-all"]
    images = []
    for arch, target in ELF_TARGETS.items():
        for source in (fixture, fixture.with_name("cxx_exceptions.cpp")):
            images.append(directory / f"{source.stem}-{arch}.so")
            run(clang, f"--target={target}", *shared, "-w", *(["-x", "c++"] if source.suffix == ".cpp" else []), source, "-o", images[-1])
    images += [image for _, _, _, image in pe_images(clang, fixture, directory, "-dll")]
    images += next(iter(macho_images(clang, fixture, directory)))[2].values()
    result = subprocess.run([str(tool), *map(str, images)], capture_output=True, text=True, timeout=280, check=False)
    print(result.stdout[-8000:])
    return result.returncode


def main():
    tool, clang, fixture = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    wanted = sys.argv[4] if len(sys.argv) > 4 else ""
    checks = []
    if wanted == "--damage":
        with tempfile.TemporaryDirectory(prefix="mint-container-damage-") as scratch:
            return damaged(tool, clang, fixture, Path(scratch))
    with tempfile.TemporaryDirectory(prefix="mint-container-matrix-") as scratch:
        for family in FAMILIES:
            checks += family(tool, clang, fixture, Path(scratch), wanted)
    errors = [error for check in checks for error in check.errors]
    print(f"{len(checks)} images, {sum(check.count for check in checks)} facts compared, {len(errors)} differences")
    for error in errors[:200]:
        print(error)
    return 1 if errors or not checks else 0


if __name__ == "__main__":
    raise SystemExit(main())
