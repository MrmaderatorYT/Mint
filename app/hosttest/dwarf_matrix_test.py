"""DWARF facts agree with llvm-dwarfdump on optimized, split, compressed and external data (DBGDATA-02)."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOOL, CLANG, FIXTURE = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), Path(sys.argv[3]).resolve()
DUMP, OBJCOPY = CLANG.parent / "llvm-dwarfdump", CLANG.parent / "llvm-objcopy"
TARGETS = {"aarch64": "aarch64-linux-android28", "x86_64": "x86_64-linux-android28", "arm": "armv7a-linux-androideabi28",
           "i386": "i686-linux-android28", "riscv64": "riscv64-linux-android35", "aarch64_be": "aarch64_be-linux-gnu"}
RANGE = re.compile(r"\[0x([0-9a-f]+), ?0x([0-9a-f]+)\)")


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"DWARF matrix: {label}\n{text}")


def run(*command, cwd=None):
    result = subprocess.run([str(part) for part in command], cwd=cwd, capture_output=True, text=True, timeout=300)
    check(result.returncode == 0, f"{Path(str(command[0])).name} exits {result.returncode}", result.stdout[-2000:] + result.stderr[-2000:])
    return result.stdout


def spans(text):
    return tuple(sorted((int(low, 16), int(high, 16)) for low, high in RANGE.findall(text) if low != high))


def place(text):
    """One spelling of the common locations for both tools; anything composite is \"other\"."""
    for pattern, name in ((r"(?:DW_OP_reg(\d+)(?: \w+)?|DWARF register (\d+))", "register"), (r"(?:DW_OP_fbreg |frame-base )\+?(-?\d+)", "frame"),
                          (r"(?:DW_OP_(?:GNU_)?entry_value\(DW_OP_reg(\d+) \w+\)(?:, DW_OP_stack_value)?|entry_value\(DWARF register (\d+)\))", "entry"),
                          (r"(?:DW_OP_(?:addrx?|GNU_addr_index) 0x[0-9a-f]+|address 0x[0-9a-f]+)", "address")):
        if match := re.fullmatch(pattern, text.strip()):
            return name, next((int(group) for group in match.groups() if group), 0)
    return "none", 0 if not text or "not available" in text else 1


def places(text):
    """Location of a variable: one place, or a sorted list of ranges with places."""
    listed = re.findall(r"\[0x([0-9a-f]+), ?0x([0-9a-f]+)\):? (.*)", text)
    if listed:
        return tuple(sorted((int(low, 16), int(high, 16), place(where)) for low, high, where in listed if low != high))
    return place(text)


def reference(path, *options, cwd=None):
    """Entries of llvm-dwarfdump: functions, inlined calls and variables with their address ranges."""
    entries, ranks = [], {}
    for block in re.split(r"(?m)^(?=0x[0-9a-f]+: )", run(DUMP, "--debug-info", *options, path, cwd=cwd)):
        head = re.match(r"0x([0-9a-f]+): ( *)DW_TAG_(\w+)", block)
        if not head:
            continue
        values = {}
        for name, value in re.findall(r"(?ms)^\s+DW_AT_(\w+)\t\((.*?)\)$(?=\n\s*DW_AT_|\s*\Z)", block):
            values[name] = value
        name = values.get("name") or re.sub(r"^0x[0-9a-f]+ ", "", values.get("abstract_origin", values.get("specification", "")))
        name = name.strip('"')
        ranks[len(head.group(2))] = (head.group(3), len(entries))
        entries.append((head.group(3), name, values))
    result = {"function": Counter(), "inlined": Counter(), "variable": Counter()}
    for tag, name, values in entries:
        low, high = values.get("low_pc"), values.get("high_pc")
        where = spans(values.get("ranges", ""))
        if low and high:
            start, end = int(low.split()[0], 16), int(high.split()[0], 16)
            where = ((start, end),) if end > start else ()
        if tag == "subprogram" and "declaration" not in values:
            result["function"][name, where] += 1
        elif tag == "inlined_subroutine":
            # For split data the tool prints the file index; the fixture is the only source file.
            file = re.sub(r"^0x[0-9a-f]+$", str(FIXTURE), values.get("call_file", "").strip('"'))
            result["inlined"][name, where, file, int(values.get("call_line", "0"), 0)] += 1
        elif tag in ("variable", "formal_parameter"):
            location = values.get("location", "")
            result["variable"][name, "parameter" if tag == "formal_parameter" else "variable", places(location)] += 1
    return result


def reference_rows(path):
    rows = Counter()
    for table in re.split(r"(?m)^debug_line\[", run(DUMP, "--debug-line", path))[1:]:
        for line in re.findall(r"(?m)^0x([0-9a-f]+) +(\d+) +(\d+) +\d+ +\d+ +\d+ +(?:\d+ +)?(.*)$", table):
            end = "end_sequence" in line[3]
            rows[int(line[0], 16), 0 if end else int(line[1]), 0 if end else int(line[2]), end] += 1
    return rows


def mint_facts(text):
    result = {"function": Counter(), "inlined": Counter(), "variable": Counter(), "rows": Counter()}
    for block in re.split(r"\n\n+", text):
        lines = block.strip("\n").split("\n")
        for match in re.finditer(r"(?m)^0x([0-9a-f]+) .*:(\d+):(\d+)( \[end sequence\])?$", block):
            result["rows"][int(match.group(1), 16), int(match.group(2)), int(match.group(3)), bool(match.group(4))] += 1
        where = spans("\n".join(line for line in lines[1:] if line.startswith("  [")))
        if match := re.match(r"function (\S*)(?: @ 0x[0-9a-f]+)?( \[declaration\])?$", lines[0]):
            if not match.group(2):
                result["function"][match.group(1), where] += 1
        elif match := re.match(r"inlined (\S+)(?: in 0x[0-9a-f]+)? depth \d+(?: called at (.*):(\d+):\d+)?$", lines[0]):
            result["inlined"][match.group(1), where, match.group(2) or "", int(match.group(3) or 0)] += 1
        elif match := re.match(r"(parameter|variable) (\S*): (?:\S+(?: ?[*&]+)?)? (.*)$", lines[0]):
            result["variable"][match.group(2), match.group(1), places("\n".join(lines[1:]) if where else match.group(3))] += 1
    return result


def differ(label, kind, ours, theirs):
    check(ours == theirs, f"{label}: {kind} differ from llvm-dwarfdump",
          f"only Mint: {list((ours - theirs).items())[:6]}\nonly llvm-dwarfdump: {list((theirs - ours).items())[:6]}")
    return sum(theirs.values())


def one(case, base):
    arch, version, bits, level = case
    label = f"{arch}-dwarf{version}-{bits}-{level}"
    directory = base / label
    directory.mkdir()
    counts = Counter()
    build = [CLANG, f"--target={TARGETS[arch]}", f"-{level}", "-g", f"-gdwarf-{version}", "-fPIC", "-ffreestanding",
             "-fbasic-block-sections=none", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,--build-id=sha1", "-Wl,-z,now"]
    if bits == 64:
        build.append("-gdwarf64")
    full = directory / "full.so"
    run(*build, FIXTURE, "-o", full)
    text = run(TOOL, full, "dwarf")
    ours, theirs = mint_facts(text), reference(full)
    for kind in ("function", "inlined", "variable"):
        counts[kind] += differ(label, kind, ours[kind], theirs[kind])
    counts["rows"] += differ(label, "line rows", ours["rows"], reference_rows(full))
    check(f"versions: {version}" in text and f"DWARF{bits}" in text and ("big" if arch.endswith("_be") else "little") + "-endian" in text, f"{label}: header", text[:300])
    if level != "O0":
        check(any(isinstance(where[0], tuple) and len(where) > 1 for _, _, where in theirs["variable"]) and theirs["inlined"], f"{label}: optimized data has lists and inlining")
    # The same facts must come from compressed and external copies.
    packed, stripped, external = (directory / name for name in ("packed.so", "stripped.so", "external.debug"))
    run(OBJCOPY, "--compress-debug-sections=zlib", full, packed)
    check(mint_facts(run(TOOL, packed, "dwarf")) == ours, f"{label}: zlib sections change the facts")
    run(OBJCOPY, "--only-keep-debug", full, external)
    run(OBJCOPY, "--strip-debug", full, stripped)
    script = directory / "script.txt"
    script.write_text(f"import-debug {external}\ndwarf\n")
    check(mint_facts(run(TOOL, stripped, "--project", directory / "p.mint", "--script", script)) == ours, f"{label}: an external object changes the facts")
    if version >= 4 and bits == 32 and arch != "riscv64":  # clang has no split data with linker relaxation.
        run(*[part for part in build if part not in ("-shared", "-nostdlib", "-fuse-ld=lld") and not str(part).startswith("-Wl")],
            "-gsplit-dwarf", "-c", FIXTURE, "-o", directory / "split.o", cwd=directory)
        skeleton = directory / "split.so"
        run(CLANG, f"--target={TARGETS[arch]}", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,--build-id=none", directory / "split.o", "-o", skeleton)
        dwo = next(directory.glob("*.dwo"))
        script.write_text(f"import-debug {dwo}\ndwarf\n")
        split = mint_facts(run(TOOL, skeleton, "--project", directory / "s.mint", "--script", script))
        expected = reference(skeleton, "--dwo", cwd=directory)
        check(sum(expected["function"].values()) == sum(theirs["function"].values()), f"{label}: llvm-dwarfdump reads the split unit")
        for kind in ("function", "inlined", "variable"):
            counts[f"split {kind}"] += differ(f"{label} split", kind, split[kind], expected[kind])
    counts["files"] += 1
    return counts


def main():
    cases = [(arch, version, bits, level) for arch in TARGETS for version in (4, 5) for bits in (32, 64) for level in ("O0", "O2")
             if bits == 32 or arch in ("aarch64", "x86_64", "aarch64_be")]
    cases += [(arch, version, 32, "O2") for arch in ("aarch64", "i386") for version in (2, 3)]
    with tempfile.TemporaryDirectory(prefix="mint-dwarf-") as temporary, ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        total = sum(pool.map(lambda case: one(case, Path(temporary)), cases), Counter())
    print("DWARF matrix equal to llvm-dwarfdump: " + ", ".join(f"{count} {name}" for name, count in total.items()))


main()
