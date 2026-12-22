"""C++ tables, this adjustments and base offsets agree with the layouts clang prints (DBGDATA-04)."""

from collections import Counter
from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOOL, CLANG, FIXTURE = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
TARGETS = {"aarch64": "aarch64-linux-android28", "x86_64": "x86_64-linux-android28", "arm": "armv7a-linux-androideabi28",
           "i386": "i686-linux-android28", "riscv64": "riscv64-linux-android35", "aarch64_be": "aarch64_be-linux-gnu"}


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"C++ layout: {label}\n{text}")


def run(*command):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=120)
    check(result.returncode == 0, f"{Path(str(command[0])).name} exits {result.returncode}", result.stdout[-2000:] + result.stderr[-2000:])
    return result.stdout


def method(text):
    """"int Left::top()" and "Left::~Left() [complete]" without the result type and the note."""
    if "[pure]" in text:
        return "__cxa_pure_virtual"
    return re.search(r"[\w]+::~?\w+\(.*?\)", text).group(0)


def clang_tables(dump):
    """Table name -> address points: (offset to top, prefix words, slots with (method, non-virtual, vcall offset))."""
    tables = {}
    for block in re.split(r"(?m)^(?=Vtable for |Construction vtable for |VTable indices for |Thunks for |VTT for |\*\*\* )", dump):
        head = re.match(r"Vtable for '(\w+)' \(\d+ entr|Construction vtable for \('(\w+)', (\d+)\) in '(\w+)'", block)
        if not head:
            continue
        name = head.group(1) or f"{head.group(4)}+{head.group(3)}:{head.group(2)}"
        points, prefix, top = [], [], 0
        for number, text, notes in re.findall(r"(?m)^ +(\d+) \| (.*)\n((?: +(?:\[|--).*\n)*)", block):
            if match := re.match(r"(?:vbase|vcall)_offset \((-?\d+)\)", text):
                prefix.append(int(match.group(1)))
            elif match := re.match(r"offset_to_top \((-?\d+)\)", text):
                top = int(match.group(1))
            elif text.endswith(" RTTI"):
                points.append((top, tuple(prefix), []))
                prefix = []
            else:
                this = re.search(r"\[this adjustment: (-?\d+) non-virtual(?:, (-?\d+) vcall offset offset)?\]", notes)
                points[-1][2].append((method(text), int(this.group(1)) if this else 0, int(this.group(2) or 0) if this else 0, "[return adjustment" in notes))
        tables[name] = points
    return tables


def mint_tables(text):
    tables, symbols = {}, {}
    for block in re.split(r"(?m)^(?=0x[0-9a-f]+ |class relationship )", text):
        head = re.match(r"0x[0-9a-f]+ (vtable|construction vtable) .*\[(decoded|partial)\]\n  linkage: (_ZT[VC]\S+)", block)
        if not head or "[import]" in block.split("\n")[0]:
            continue
        check(head.group(2) == "decoded", f"{head.group(3)} is decoded", block)
        if match := re.fullmatch(r"_ZTC\d+([A-Za-z]+)(\d+)_\d+(\w+)", head.group(3)):
            name = f"{match.group(1)}+{match.group(2)}:{match.group(3)}"
        else:
            name = re.fullmatch(r"_ZTV\d+(\w+)", head.group(3)).group(1)
        points = []
        for line in block.split("\n"):
            if match := re.search(r"address-point=0x[0-9a-f]+ offset-to-top=(-?\d+)", line):
                points.append([int(match.group(1)), (), []])
            elif match := re.search(r"virtual-base and vcall offsets: (.*)", line):
                points[-1][1] = tuple(int(word) for word in match.group(1).split())
            elif match := re.match(r" +(?:slot )?0x[0-9a-f]+(?: -> 0x[0-9a-f]+)? (.*?)(?: \[code\]| \[relocation\])?(?: this-adjustment=(\S+)(?: \((-?\d+) \+ word at address-point(-\d+)\))?( \[also adjusts the result\])?)?$", line):
                target, value, plain, vcall, covariant = match.groups()
                points[-1][2].append((target if target == "__cxa_pure_virtual" else method(target), int(plain or (value if value else 0)), int(vcall or 0), bool(covariant)))
                if vcall:
                    symbols[name, len(points) - 1, len(points[-1][2]) - 1] = int(value)
        tables[name] = [tuple(point) for point in points]
    return tables, symbols


def clang_bases(dump):
    """Class -> its direct bases as (name, offset, is virtual)."""
    result = {}
    for block in dump.split("*** Dumping AST Record Layout")[1:]:
        rows = re.findall(r"(?m)^ *(\d+) \|( +)(?:struct|class) (\w+)(.*)$", block)
        if rows:
            result[rows[0][2]] = {(name, int(offset), "virtual" in note) for offset, indent, name, note in rows[1:] if len(indent) == 3 and "base" in note}
    return result


def main():
    counts = Counter()
    with tempfile.TemporaryDirectory(prefix="mint-cxx-") as temporary:
        for arch, triple in TARGETS.items():
            for level in ("O0", "O2"):
                label, binary = f"{arch}-{level}", Path(temporary) / f"{arch}-{level}.so"
                dump = run(CLANG, f"--target={triple}", "-std=c++17", f"-{level}", "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fuse-ld=lld", FIXTURE, "-o", binary,
                           "-Xclang", "-fdump-vtable-layouts", "-Xclang", "-fdump-record-layouts")
                text = run(TOOL, binary, "cxx")
                expected, (ours, resolved) = clang_tables(dump), mint_tables(text)
                check(set(ours) == set(expected), f"{label}: tables", f"{sorted(ours)}\n{sorted(expected)}")
                for name, points in expected.items():
                    check([(top, prefix) for top, prefix, _ in ours[name]] == [(top, prefix) for top, prefix, _ in points], f"{label}: {name}: address points", f"{ours[name]}\n{points}")
                    for number, (mine, theirs) in enumerate(zip(ours[name], points)):
                        check([slot[:3] for slot in mine[2]] == [slot[:3] for slot in theirs[2]] and all(slot[3] for slot, want in zip(mine[2], theirs[2]) if want[3]),
                              f"{label}: {name}: slots of address point {number}", f"{mine[2]}\n{theirs[2]}")
                        counts["slots"] += len(theirs[2])
                        width = 4 if arch in ("arm", "i386") else 8
                        for index, (_, plain, vcall, _) in enumerate(theirs[2]):
                            if vcall:
                                word = theirs[1][len(theirs[1]) - (-vcall // width - 2)]
                                check(resolved[name, number, index] == plain + word, f"{label}: {name}: adjustment through the table", str(theirs))
                                counts["adjustments through a table word"] += 1
                            counts["plain adjustments"] += bool(plain and not vcall)
                    counts["construction tables" if ":" in name else "tables"] += 1
                bases = clang_bases(dump)
                for name, body in re.findall(r"(?m)^class relationship typeinfo for (\w+) .*\n((?:  .*\n)*)", text):
                    found = {(base, int(offset), kind == "virtual") for base, kind, offset in re.findall(r"  typeinfo for (\w+) (virtual|nonvirtual) base object-offset=(-?\d+)", body)}
                    check(found == {base for base in bases[name] if not base[2]} | {base for base in found if base[2] and base in bases[name]} and
                          len(found) == len(body.splitlines()), f"{label}: bases of {name}", f"{body}\n{bases[name]}")
                    counts["bases"] += len(found)
                counts["files"] += 1
    check(all(counts[key] for key in ("construction tables", "adjustments through a table word", "plain adjustments", "bases")), "every shape is covered", str(counts))
    print("C++ layouts equal to clang: " + ", ".join(f"{count} {name}" for name, count in counts.items()))


main()
