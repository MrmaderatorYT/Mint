"""Compare Clang and optional build_msvc_pdb.cmd output with llvm-pdbutil (DBGDATA-03)."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
for argument in ("mint_headless", "clang", "llvm_pdbutil", "fixture"):
    parser.add_argument(argument, type=Path)
parser.add_argument("--msvc", type=Path, help="directory with both x64 EXE/PDB pairs from build_msvc_pdb.cmd")
args = parser.parse_args()
TOOL, CLANG, PDBUTIL, FIXTURE = args.mint_headless.resolve(), args.clang, args.llvm_pdbutil, args.fixture.resolve()
TARGETS = {"x86_64": "x86_64-pc-windows-msvc", "aarch64": "aarch64-pc-windows-msvc", "i386": "i686-pc-windows-msvc"}
SIZES = {"unsigned long": "u32", "long": "i32", "short": "i16", "unsigned short": "u16", "bool": "bool", "double": "f64", "float": "f32", "wchar_t": "u16",
         "__int64": "i64", "void*": "void*", "char": "char", "int": "i32", "unsigned": "u32", "unsigned char": "u8"}
# Win64 and ARM64 have one calling convention; 32-bit methods use thiscall and stay without a prototype.
PROTOTYPES = {"walk": "uint32_t(Node* arg0, uint32_t arg1, float arg2)", "variadic": "int32_t(char* arg0, ...)",
              "Counter::add": "int32_t(Counter* this_, int32_t arg0, Node* arg1)", "Counter::make": "int32_t(int32_t arg0)",
              "Derived::visit": "int32_t(Derived* this_, int32_t arg0)", "entry": "int32_t(void)"}


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"PDB matrix: {label}\n{text}")


def run(*command):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=120)
    check(result.returncode == 0, f"{Path(str(command[0])).name} exits {result.returncode}", result.stdout[-2000:] + result.stderr[-2000:])
    return result.stdout


def differ(label, kind, ours, theirs):
    check(ours == theirs, f"{label}: {kind} differ from llvm-pdbutil",
          f"only Mint: {list((ours - theirs).items())[:6]}\nonly llvm-pdbutil: {list((theirs - ours).items())[:6]}")
    return sum(theirs.values())


def aggregates(text, width):
    """Name, size and fields of each complete class or union, as Mint should write them."""
    records = {match.group(1): match.group(2) + match.group(3) for match in re.finditer(r"(?ms)^ +(0x[0-9A-F]+) \| (LF_\w+)(.*?)(?=^ +0x[0-9A-F]+ \||\Z)", text)}
    bits = {index: re.search(r"type = (0x[0-9A-F]+)(?: \((.*?)\))?, bit offset = (\d+), # bits = (\d+)", body).groups() for index, body in records.items() if body.startswith("LF_BITFIELD")}
    result, bitfields = {}, Counter()
    for body in records.values():
        head = re.match(r"LF_(STRUCTURE|CLASS|UNION) \[size = \d+\] `(.*?)`", body)
        if not head or "forward ref" in body.split("options:")[1].split("\n")[0].split("|")[0] or "forward ref" in body:
            continue
        size = int(re.search(r"sizeof (\d+)", body).group(1))
        listing = records[re.search(r"field list: (0x[0-9A-F]+)", body).group(1)]
        fields, simple = {}, {}
        if "LF_VFUNCTAB" in listing:
            fields["vfptr"] = 0
        for name, index, simple_name, offset in re.findall(r"LF_MEMBER \[name = `(.*?)`, Type = (0x[0-9A-F]+)(?: \((.*?)\))?, offset = (\d+)", listing):
            if index in bits:
                _, _, first, count = bits[index]
                fields[f"bits_{offset}"] = int(offset)
                bitfields[name, f"bits_{offset}", int(first), int(count)] += 1
            else:
                name = {"pointer": "field_3"}.get(name, name)  # Reserved in Mint's type language.
                fields[name] = int(offset)
                if simple_name in SIZES:
                    simple[name] = SIZES[simple_name]
        for number, offset in enumerate(re.findall(r"LF_BCLASS\s+type = 0x[0-9A-F]+, offset = (\d+)", listing), 1):
            fields[f"base_{number}"] = int(offset)
        result[head.group(2)] = (size, fields, simple, "LF_VBCLASS" in listing)
    return result, bitfields


def symbols(text, bases):
    functions, data = Counter(), Counter()
    for name, section, offset, size in re.findall(r"S_[GL]PROC32 \[size = \d+\] `(.*?)`\n.*?\n? *(?:parent.*?addr = |addr = )(\d+):(\d+), code size = (\d+)", text):
        low = bases[int(section)] + int(offset)
        functions[name, low, low + int(size)] += 1
    for name, section, offset in re.findall(r"S_[GL]DATA32 \[size = \d+\] `(.*?)`\n.*?addr = (\d+):(\d+)", text):
        data[name, bases[int(section)] + int(offset)] += 1
    return functions, data


def one(case, base, msvc=None):
    arch, level = case
    label = ("msvc-" if msvc else "clang-") + f"{arch}-{level}"
    folder = msvc or base
    binary, pdb = folder / f"{label}.exe", folder / f"{label}.pdb"
    if msvc:
        check(binary.is_file() and pdb.is_file(), f"{label}: expected {binary} and {pdb}")
    else:
        source = base / f"{label}.obj"
        run(CLANG, f"--target={TARGETS[arch]}", f"-{level}", "-g", "-gcodeview", "-fno-rtti", "-fno-stack-protector", "-c", FIXTURE, "-o", source)
        run(CLANG.parent / "lld", "-flavor", "link", "/debug", "/entry:entry", "/subsystem:console", "/nodefaultlib", "/noimplib", source, f"/out:{binary}", f"/pdb:{pdb}")
    dump = run(PDBUTIL, "dump", "-symbols", "-globals", pdb)
    if msvc:
        check(re.search(r"machine = intel x86-x64, Ver = Microsoft .*, language = c\+\+", dump),
              f"{label}: expected an x64 MSVC compilation record", dump[:2000])
    script = base / f"{label}.txt"
    script.write_text(f"import-debug {pdb}\ndwarf\n")
    text = run(TOOL, binary, "--project", base / f"{label}.mint", "--script", script)
    check("Identity: verified" in text, f"{label}: PE/PDB identity", text[:2000])
    types = run(PDBUTIL, "dump", "-types", pdb)
    headers = re.findall(r"SECTION HEADER #\d+\n.*?(\w+) virtual size\n +(\w+) virtual address", run(PDBUTIL, "dump", "-section-headers", pdb), re.S)
    image = 0x400000 if arch == "i386" else 0x140000000
    bases = {number: image + int(address, 16) for number, (_, address) in enumerate(headers, 1)}
    counts = Counter()
    expected, bitfields = aggregates(types, 4 if arch == "i386" else 8)
    declared = {match.group(1): (int(match.group(2)), match.group(3)) for match in re.finditer(r"(?m)^type (\S+) size=(\d+) (.*)$", text)}
    for name, (size, fields, simple, virtual) in expected.items():
        if virtual:
            check(name not in declared or declared[name][1] == "[not importable]", f"{label}: a virtual base got a fixed layout", str(declared.get(name)))
            continue
        check(name in declared and declared[name][0] == size, f"{label}: {name} has size {size}", str(declared.get(name)))
        body = re.search(r"\{(.*)\}$", declared[name][1]).group(1)
        ours = {part.split(":", 1)[0]: part.split(":", 1)[1].rsplit("@", 1) for part in body.split(";")}
        ours.pop("pdb_tail", None)
        check({field: int(place[1]) for field, place in ours.items()} == fields, f"{label}: fields of {name}", f"{declared[name][1]}\n{fields}")
        for field, kind in simple.items():
            check(ours[field][0] == kind, f"{label}: {name}.{field} is {kind}", declared[name][1])
        counts["types"] += 1
        counts["fields"] += len(fields)
    ours = Counter({(name, unit, int(first), int(count)): 1 for name, unit, first, count in re.findall(r"(?m)^  bitfield (\w+): (\w+), first bit (\d+), (\d+) bits?$", text)})
    counts["bitfields"] += differ(label, "bitfields", ours, bitfields)
    functions, data = symbols(dump, bases)
    blocks = {match.group(1): match for match in re.finditer(r"(?m)^function (.+) @ 0x[0-9a-f]+\n(?:  ([^\[\n].*)\n)?((?:  \[.*\n)+)", text)}
    ours = Counter()
    for name, match in blocks.items():
        for low, high in re.findall(r"\[0x([0-9a-f]+),0x([0-9a-f]+)\)", match.group(3)):
            ours[name, int(low, 16), int(high, 16)] += 1
    counts["functions"] += differ(label, "functions", ours, Counter(set(functions)))
    ours = Counter({(name, int(at, 16)): 1 for name, at in re.findall(r"(?m)^variable (.+): .*PE address 0x([0-9a-f]+)$", text)})
    missing = {name for name, _ in data} - {name for name, _ in ours}
    check(not missing and set(data) <= set(ours), f"{label}: global data", f"{data}\n{ours}")
    counts["globals"] += len(set(data))
    for name, prototype in PROTOTYPES.items():
        check(name in blocks, f"{label}: missing function {name}", str(list(blocks)))
        if arch == "i386" and "this_" in prototype:
            check(not (blocks[name].group(2) or ""), f"{label}: {name} has no prototype for thiscall", blocks[name].group(0))
        else:
            check(blocks[name].group(2) == prototype, f"{label}: prototype of {name}", blocks[name].group(0))
            counts["prototypes"] += 1
    rows, wanted = Counter(), Counter()
    for at, line in re.findall(r"(?im)^0x([0-9a-f]+) .*pdb_matrix\.cpp:(\d+):\d+$", text):
        rows[int(at, 16), int(line)] += 1
    for section, start, body in re.findall(r"(?ms)^ +(\d{4}):([0-9A-F]{8})-[0-9A-F]{8}, line/.*?$(.*?)(?=^ +\d{4}:[0-9A-F]{8}-|^ *\S*pdb_matrix|^ +Mod |\Z)", run(PDBUTIL, "dump", "-l", pdb)):
        for line, offset in re.findall(r"(\d+) ([0-9A-F]{8})", body):
            wanted[bases[int(section)] + int(offset, 16), int(line)] += 1
    counts["rows"] += differ(label, "source lines", rows, wanted)
    check(all(counts[key] for key in ("types", "fields", "bitfields", "functions", "globals", "prototypes", "rows")),
          f"{label}: every kind is covered", str(counts))
    counts["files"] += 1
    return counts


def main():
    cases = [(arch, level) for arch in TARGETS for level in ("O0", "O2")]
    with tempfile.TemporaryDirectory(prefix="mint-pdb-") as temporary, ThreadPoolExecutor(3) as pool:
        base = Path(temporary)
        total = sum(pool.map(lambda case: one(case, base), cases), Counter())
        print("Clang PDB matrix equal to llvm-pdbutil: " + ", ".join(f"{count} {name}" for name, count in total.items()))
        if args.msvc:
            total = sum((one(("x86_64", level), base, args.msvc.resolve()) for level in ("Od", "O2")), Counter())
            print("MSVC PDB matrix equal to llvm-pdbutil: " + ", ".join(f"{count} {name}" for name, count in total.items()))


main()
