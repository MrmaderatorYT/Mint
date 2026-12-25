"""Jumps that the linker leads through a few instructions of its own (BLK-28).

In Thumb code the stub of an import is ARM code, so a jump to it goes through such a piece. On ARM and AArch64 a target
that is too far away needs one as well. With and without symbols the report has to show the calls of the source, a
function that ends with such a jump has to be found by its address, and the listing has to use the instruction set of
the function it shows. The recovered functions run next to the original ones. The images are only read.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from semantic_differential_test import PRELUDE, run

TARGETS = {  # The triple, the size of a word, and the names of the pieces.
    "thumb": (["--target=armv7a-linux-androideabi28", "-mthumb"], 32, ("dep_next", "dep_note", "free", "strlen", "exit", "in_arm", "in_thumb", "away", "to_arm")),
    "arm": (["--target=armv7a-linux-androideabi28", "-marm"], 32, ("in_arm", "in_thumb", "away", "to_arm")),
    "aarch64": (["--target=aarch64-linux-android28"], 64, ("away", "to_arm")),
    "x86_64": (["--target=x86_64-linux-android28"], 64, ()),
}
KINDS = {"library": ["-shared", "-fPIC", "-Wl,-Bsymbolic"], "program": ["-no-pie", "-fno-pic", "-Wl,-e,passes", "-Wl,--export-dynamic"]}
# Two pieces of code that a direct jump of ARM, Thumb or AArch64 cannot connect, each in a segment of its own.
APART = """PHDRS { headers PT_PHDR PHDRS; start PT_LOAD FILEHDR PHDRS FLAGS(4); far PT_LOAD FLAGS(5); near PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); dynamic PT_DYNAMIC FLAGS(6); }
SECTIONS {
  . = 0x100000 + SIZEOF_HEADERS;
  .dynsym : { *(.dynsym) } :start :headers
  .gnu.version : { *(.gnu.version) } :start
  .gnu.version_r : { *(.gnu.version_r) }
  .gnu.hash : { *(.gnu.hash) }
  .hash : { *(.hash) }
  .dynstr : { *(.dynstr) }
  .rel.dyn : { *(.rel.dyn .rela.dyn) }
  .rel.plt : { *(.rel.plt .rela.plt) }
  .rodata : { *(.rodata .rodata.*) }
  . = 0x200000; .text_far : { *(.text_far) } :far
  . = 0x12000000; .text : { *(.text .text.*) } :near
  .plt : { *(.plt) *(.iplt) }
  . = ALIGN(0x10000); .dynamic : { *(.dynamic) } :data :dynamic
  .got : { *(.got) } :data
  .got.plt : { *(.got.plt) }
  .data : { *(.data .data.*) }
  .bss : { *(.bss .bss.*) }
  /DISCARD/ : { *(.ARM.exidx* .eh_frame* .comment) }
}
"""
FREESTANDING = ["-nostdlib", "-fuse-ld=lld", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-w", "-O2"]
CALLS = {
    "passes": ["dep_next"], "notes": ["dep_note"], "drops": ["free"], "measures": ["strlen"], "stops": ["exit"], "checked": ["stops"], "hidden": ["dep_next"],
    "to_arm": ["in_arm"], "to_thumb": ["in_thumb"], "to_away": ["away"], "back": ["to_arm"], "uses": ["in_arm", "in_thumb", "away"], "gives": [],
}
ARGUMENTS = {"dep_note": 2}
VOID = ("drops", "stops", "gives")  # What an undeclared import returns is not known: `notes` returns what it leaves there.
EXECUTED = ("passes", "checked", "hidden", "to_arm", "to_thumb", "to_away", "back", "uses")
HEADER = re.compile(r"(?m)^(\w+) (\w+)\((.*)\) \{$")
CALL = re.compile(r"\(\([\w *]+\(\*\)\(([^()]*)\)\)(\w+)\)\(")
OPEN = re.compile(r"/\* (?:partial|unsupported|error): ((?!Call signature)[^\n]*)")


def linked(clang, fixture, target, kind, directory):
    flags = [*TARGETS[target][0], *FREESTANDING]
    libraries = []
    for name, symbols in (("libdep.so", ("dep_next", "dep_note")), ("libc.so", ("exit", "free", "strlen"))):
        source, library = directory / f"{name}.c", directory / name
        source.write_text("".join(f"void {symbol}(void) {{}}\n" for symbol in symbols), encoding="utf-8")
        versions = directory / f"{name}.map"
        versions.write_text(f"{'LIBC' if name == 'libc.so' else 'DEP'} {{ global: {'; '.join(symbols)}; }};\n", encoding="utf-8")
        run(clang, *flags, "-shared", "-fPIC", f"-Wl,-soname,{name}", f"-Wl,--version-script={versions}", source, "-o", library)
        libraries.append(library)
    image, stripped, layout = directory / "image", directory / "stripped", directory / "layout.ld"
    layout.write_text(APART, encoding="utf-8")
    run(clang, *flags, *KINDS[kind], f"-Wl,-T,{layout}", fixture, *libraries, "-o", image)
    run(clang.parent / "llvm-strip", "--strip-all", "-o", stripped, image)
    return image, stripped


def symbols_of(clang, image, target):
    """Address and size of every function, from the symbol table and not from Mint. A piece has the name of its target."""
    found, pieces = {}, {}
    for line in run(clang.parent / "llvm-readelf", "-sW", image).splitlines():
        fields = line.split()
        if len(fields) != 8 or fields[3] != "FUNC" or fields[6] == "UND":
            continue
        address, size = int(fields[1], 16) & ~(1 if target in ("thumb", "arm") else 0), int(fields[2], 0)
        piece = re.fullmatch(r"__\w+Thunk_(\w*)", fields[7])
        if piece:
            pieces[piece[1] or "away"] = address  # A local function of another section has no name here.
        else:
            found[fields[7]] = (address, size)
    return found, pieces


def reports_of(tool, image, project, symbols, names):
    script = project.with_suffix(".txt")
    script.write_text("".join(f"decompile {symbols[name][0]:#x}\n" for name in names), encoding="utf-8")
    text = run(tool, image, "--project", project, "--script", script)
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", text)[1:]
    if len(reports) != len(names):
        raise RuntimeError(f"expected {len(names)} reports, got {len(reports)}: {text[-300:]}")
    return dict(zip(names, reports))


def callee(name, symbols, pieces):
    """The function of the source that a name in the pseudo-C stands for."""
    if name.startswith("sub_"):
        address = int(name[4:], 16)
        return next((known for known, place in (*((n, s[0]) for n, s in symbols.items()), *pieces.items()) if place == address), name)
    thunk = re.fullmatch(r"__\w+Thunk_(\w*)", name)
    return (thunk[1] or "away") if thunk else name.removesuffix("_plt")


def instructions(tool, image, address, size):
    rows = [line.split("\t") for line in run(tool, image, "listing", f"{address:#x}").splitlines() if line.startswith("0x")]
    # The third field is the text with the bytes, and a name that the symbols give to a target.
    return [row[:2] for row in rows if int(row[0], 16) < address + size]


def execute(compiler, fixture, target, reports, symbols, pieces, directory):
    """Runs the recovered functions next to the original ones. What they call is the function of the source."""
    bits = TARGETS[target][1]
    declarations, checks, objects = "", "", []
    for name in EXECUTED:
        header, source = HEADER.search(reports[name]), directory / f"{name}.c"
        called = {shown: callee(shown, symbols, pieces) for _, shown in CALL.findall(reports[name])}
        text = re.sub(r"(?m)^    (uint(?:32|64)_t|uintptr_t) (in_(?:sp|rsp));$", r"    _Alignas(16) uint64_t entry_stack[64] = {0}; \1 \2 = 512;", reports[name])
        text = re.sub(r"(?m)^    (uint(?:32|64)_t|uintptr_t) (in_\w+);$", r"    \1 \2 = 0x5a5a;", text)
        # The stack of the recovered 32-bit code has no 64-bit address.
        text = re.sub(r"\(uintptr_t\)in_r?sp ([+-]) ", r"(uintptr_t)entry_stack + 256 \1 ", text)
        source.write_text(PRELUDE + "#define op_trap __builtin_trap\n" + "".join(f"extern void {real}(void);\n" for real in sorted(set(called.values()))) +
                          "".join(f"#define {shown} {real}\n" for shown, real in called.items() if shown != real) +
                          re.sub(rf"\b{header[2]}(?=\({re.escape(header[3])}\) \{{)", f"rec_{name}", text), encoding="utf-8")
        run(compiler, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", "-c", source, "-o", source.with_suffix(".o"))
        objects.append(source.with_suffix(".o"))
        declarations += f"extern {header[1]} rec_{name}({header[3]});\n"
        checks += (f"  for (word a = 0; a <= 100; ++a) if ({name}(a) != (word)rec_{name}(a)) {{ printf(\"{name}(%u): %llx instead of %llx\\n\", (unsigned)a, "
                   f"(unsigned long long)rec_{name}(a), (unsigned long long){name}(a)); break; }}\n")
    source = re.sub(r"(?m)^extern .*(free|strlen|exit)\(.*$", "", fixture.read_text(encoding="utf-8")).replace("static ", "")
    harness = directory / "main.c"
    harness.write_text(PRELUDE + f"#include <string.h>\n#define WORD uint{bits}_t\nuint64_t op_undefined() {{ return 0xdeadbeefcafef00dull; }}\n" + source +
                       "word dep_next(word a) { return a * 5 + 9; }\nvoid dep_note(word *at, word value) { at[0] = value; }\n" + declarations +
                       "int main(void) {\n" + checks + "  return 0; }\n", encoding="utf-8")
    program = directory / "program"
    run(compiler, "-std=gnu11", "-O1", "-w", "-fno-builtin", harness, *objects, "-o", program)
    result = subprocess.run([str(program)], capture_output=True, text=True, timeout=60, check=False)
    if result.returncode:
        return len(EXECUTED), [f"the program stopped with {result.returncode}: {result.stdout[-300:]}"]
    return len(EXECUTED), [f"{line}\n{reports[line.split('(')[0]]}" for line in result.stdout.splitlines()]


def check(tool, compiler, clang, fixture, target, kind, directory):
    directory.mkdir(parents=True)
    image, stripped = linked(clang, fixture, target, kind, directory)
    symbols, pieces = symbols_of(clang, image, target)
    problems, executed = [], 0
    if set(pieces) != set(TARGETS[target][2]):
        problems.append(f"the linker made pieces for {sorted(pieces)}")
    for file in (image, stripped):
        label = file.name
        found = {int(line.split("\t")[0], 16): line.split("\t")[1:] for line in run(tool, file, "functions").splitlines() if line.startswith("0x")}
        missing = [name for name in CALLS if symbols[name][0] not in found]
        if missing:
            problems.append(f"{label}: not found: {missing}")
            continue
        if file is stripped and found[symbols["hidden"][0]][1] != "address":
            problems.append(f"{label}: `hidden` comes from {found[symbols['hidden'][0]][1]}")
        extra = set(found) - {place for place, _ in symbols.values()} - set(pieces.values())
        if any(found[address][1] != "plt-stub" for address in extra):
            problems.append(f"{label}: no function starts at {[hex(address) for address in extra if found[address][1] != 'plt-stub']}")
        reports = reports_of(tool, file, directory / f"{label}.mint", symbols, CALLS)
        if reports_of(tool, file, directory / f"{label}.mint", symbols, CALLS) != reports:
            problems.append(f"{label}: the reopened project shows other text")
        if "mode=restored" not in run(tool, file, "--project", directory / f"{label}.mint", "summary"):
            problems.append(f"{label}: the saved analysis is not used")
        for name, report in reports.items():
            shown = Counter((callee(called, symbols, pieces), 0 if types in ("", "void") else types.count(",") + 1) for types, called in CALL.findall(report))
            wanted = Counter((called, ARGUMENTS.get(called, 1)) for called in CALLS[name])
            # Without symbols nothing calls the target of the piece itself, so its code belongs to the function that jumps there.
            merged = file is stripped and not shown and all(called in ("in_arm", "in_thumb", "away") for called in CALLS[name]) and " complete " in report[:50]
            if shown != wanted and not merged:
                problems.append(f"{label} {name}: calls {dict(shown)} instead of {dict(wanted)}\n{report}")
            problems += [f"{label} {name}: {reason[:200]}\n{report}" for reason in OPEN.findall(report)]
            header = HEADER.search(report)
            if header is None or len(header[3].split(",")) != (2 if name == "notes" else 1) or \
                    (header[1] == "void") != (name in VOID) and (name, target) != ("gives", "x86_64"):  # There the stored address is still in rax.
                problems.append(f"{label} {name}: header {header and header[0]}")
            if ("__builtin_unreachable" in report) != (name in ("stops", "checked")):
                problems.append(f"{label} {name}: whether the call returns is wrong\n{report}")
        if not re.search(r"Library memory contracts: .*\bfree\b", reports["drops"]) and (file is stripped or "free" not in pieces):
            problems.append(f"{label}: no contract of the library\n{reports['drops']}")
        for name, target_of in (("passes", "dep_next"), ("to_away", "away")):
            if pieces.get(target_of) not in found or found[pieces[target_of]][2] == "shared":
                continue  # Without symbols a piece that is called as well belongs to the function that jumps there, too.
            piece, jump = pieces[target_of], symbols[name][0] + symbols[name][1] - 4
            view = run(tool, file, "xrefs", f"{piece:#x}")
            if f"{jump:08x}  tail call             in {name}\n" not in view or "indirect branch" in view:
                problems.append(f"{label}: the jump of {name} is not among the callers of its piece:\n{view}")
        for name in ("in_arm", "in_thumb", "to_arm", "to_thumb"):
            if instructions(tool, file, *symbols[name]) != instructions(tool, image, *symbols[name]):
                problems.append(f"{label}: the listing of {name} depends on the symbols: {instructions(tool, file, *symbols[name])}")
        if not problems:
            here = directory / f"run-{label}"
            here.mkdir()
            count, wrong = execute(compiler, fixture, target, reports, symbols, pieces, here)
            executed += count
            problems += [f"{label} {problem}" for problem in wrong]
    return executed, problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool"); parser.add_argument("compiler")
    parser.add_argument("clang", type=Path); parser.add_argument("fixture", type=Path)
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    jobs = [(target, kind) for target in TARGETS for kind in KINDS if args.only in f"{target}-{kind}"]
    with tempfile.TemporaryDirectory(prefix="mint-thunks-") as temporary:
        def one(job):
            label = "-".join(job)
            try:
                executed, problems = check(args.tool, args.compiler, args.clang, args.fixture, *job, (args.keep or Path(temporary)) / label)
            except (RuntimeError, SystemExit) as error:
                executed, problems = 0, [str(error)[-1500:]]
            return executed, [f"{label} {problem}" for problem in problems]
        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(one, jobs))
    problems = [problem for _, found in outcomes for problem in found]
    print(f"{2 * len(jobs)} images, {sum(executed for executed, _ in outcomes)} recovered functions executed, {len(problems)} problems")
    for problem in problems[:12]:
        print(f"linker thunks: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
