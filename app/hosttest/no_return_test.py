"""The code behind a call that does not return (BLK-14) and a breakpoint (BLK-42).

ARM and Thumb put the constants of a function behind its last instruction, and that is often the call of an error handler.
Everywhere the next function can stand there. The bodies found in an image without symbols have to lie in the code that the
symbols of the same image give to each function: no constant is read as an instruction, no function runs into the next one,
and nothing else is taken for a function. What a call does come back from stays in the body. A project has to give the same
when it is opened again, and a patch that lets the handler return has to give what an analysis of the patched file gives.
The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from function_results_test import HEADER, LEVELS, TARGETS
from semantic_differential_test import run

NAMED = ("aarch64", "x86_64", "x86_32", "riscv64", "riscv32", "arm", "thumb", "pe64", "pe32", "pe64_arm")
NEVER = ("stopped", "reported", "refused", "refused_deeply", "refuses", "either", "ping", "pong", "pretended", "uses_pretended", "ended",
         "crashed", "crashed_deeply", "trapped", "trapped_deeply", "undefined", "undefined_deeply", "finished", "finished_deeply")
ENDING = ("stopped", "crashed", "trapped", "undefined")  # The others end with a call.
RETURNING = ("checked", "checked_deeply", "checked_at_once", "checked_hard", "started", "sum_of", "after_break", "by_pointer", "chosen")
# The compiler does not know that `refuses` never returns and lets code follow its call.
CUT = ("uses_pretended", "checked_at_once")
ENDS = "the callee does not return"
# A return, and fill for the rest of the jump that it replaces.
RETURN = {"aarch64": "c0035fd6", "pe64_arm": "c0035fd6", "arm": "1eff2fe1", "thumb": "7047", "riscv64": "8280", "riscv32": "8280",
          "x86_64": "c3", "x86_32": "c3", "pe64": "c3", "pe32": "c3"}
FILL = {"thumb": "00bf", "riscv64": "0100", "riscv32": "0100", "x86_64": "90", "x86_32": "90", "pe64": "90", "pe32": "90"}
# A break point as long as the trap that it replaces.
BREAK = {"aarch64": "00003ed4", "pe64_arm": "00003ed4", "arm": "700020e1", "thumb": "00be", "riscv64": "0290", "riscv32": "0290",
         "x86_64": "cc90", "x86_32": "cc90", "pe64": "cc90", "pe32": "cc90"}
# What compilers write between functions and behind calls that do not return. The decoder reads `ud1` without its operand, 0xc0.
INTEL = rb"\xcc|\x0f\x0b|\xc0|\x66*\x90|[\x66\x2e]*\x0f\x1f(?:\x00|\x40.|\x44..|\x80.{4}|\x84.{5})"
FILLER = {"aarch64": rb"\x1f\x20\x03\xd5|\0\0\x40\xd4|\0{4}", "pe64_arm": rb"\x1f\x20\x03\xd5|\x20\0\x20\xd4|\0\0\x40\xd4|\0{4}", "arm": rb"\x00\xf0\x20\xe3|\xf0\0\xf0\xe7|\xd4{4}", "thumb": rb"\x00\xbf|\x00\xde|\xd4\xd4",
          "riscv64": rb"\x01\0|\x13\0{3}", "riscv32": rb"\x01\0|\x13\0{3}", "x86_64": INTEL, "x86_32": INTEL, "pe64": INTEL, "pe32": INTEL}


# The loop hides what process it is from the code in front of the call. Only the finished proof shows it, and nothing else
# in this library makes the search start again. Another function follows, so there is no fill that would show it as well.
PROCESS = """
__declspec(dllimport) void *__stdcall GetCurrentProcess(void);
__declspec(dllimport) int __stdcall TerminateProcess(void *, unsigned);
volatile unsigned seen;
__attribute__((noreturn, noinline)) void finished(unsigned code) {
    void *self = GetCurrentProcess();
    while (seen & 1) {}
    TerminateProcess(self, code);
    __builtin_unreachable();
}
__attribute__((noreturn, noinline)) void finished_deeply(unsigned code) { seen = code * 3; finished(code + 1); }
__declspec(dllexport) unsigned checked(unsigned a) { if (a > 100) finished_deeply(a); return a * 3; }
"""

# Calls inside of this library go through its own linkage table, because another library can replace the functions. Two of them
# end with the call. The compiler of the third one knows nothing about its callee and lets code follow.
OWN_TABLE = """
volatile unsigned seen;
void __libc_init(void *, void *, void *, void *) __attribute__((noreturn));
__attribute__((noreturn, noinline)) void stopped(unsigned code) { for (;;) seen = code; }
__attribute__((optnone, noinline)) void crashed(unsigned code) { for (;;) seen = code; }
unsigned checked(unsigned a) { if (a > 100) stopped(a); return a * 3; }
unsigned checked_deeply(unsigned a) { if (a > 50) stopped(a + 1); return a * 5; }
unsigned chosen(unsigned a) { if (a > 7) crashed(a); return seen + a; }
void finished(void *raw) { seen = 1; __libc_init(raw, 0, 0, 0); }
unsigned sum_of(unsigned a, unsigned b) { return a + b * seen; }
"""


def build(clang, fixture, target, level, directory, visibility="hidden"):
    """The image without symbols, and the pieces of code that the symbols give to every function."""
    windows = target.startswith("pe")
    stem = f"{target}-{level}"
    image, whole, listing = directory / f"{stem}.{'dll' if windows else 'so'}", directory / f"{stem}-symbols.so", directory / f"{stem}.map"
    flags = [*(flag.replace("-unknown-elf", "-linux-gnu") for flag in TARGETS[target]), f"-{level}", "-ffreestanding", "-fno-builtin",
             "-nostdlib", "-w", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fno-exceptions"]
    if target in ("arm", "thumb"):
        flags.append("-mno-movt")  # Every large number is a constant behind the code.
    if windows:
        definition, library = directory / "kernel32.def", directory / "kernel32.lib"
        names = ("GetCurrentProcess@0", "TerminateProcess@8") if target == "pe32" else ("GetCurrentProcess", "TerminateProcess")
        definition.write_text("LIBRARY kernel32.dll\nEXPORTS\n" + "\n".join(names) + "\n", encoding="utf-8")
        machine = {"pe64": "i386:x86-64", "pe32": "i386", "pe64_arm": "arm64"}[target]
        run(clang.parent / "llvm-dlltool", "-m", machine, "-k", "-d", definition, "-l", library)
        run(clang, *flags, f"-Wl,/map:{listing}", fixture, library, "-o", image)
        text = listing.read_text(encoding="utf-8")
        found = re.findall(r"(?m)^ 0001:\w{8}\s+(\S+)\s+(\w{16})", text)
        starts = sorted({int(address, 16) for _, address in found})
        # The linker fills the rest of the section.
        end = starts[0] + parts(image.read_bytes())[0][1]
        code = {name.removeprefix("_") if target == "pe32" else name:
                [(int(address, 16), min((at for at in starts if at > int(address, 16)), default=end))] for name, address in found}
        return image, code
    if visibility != "hidden":
        flags.remove("-Wl,-Bsymbolic")
    run(clang, *flags, f"-fvisibility={visibility}", fixture, "-o", whole)
    run(clang.parent / "llvm-strip", "--strip-all", whole, "-o", image)
    return image, symbol_code(clang, whole, target)


def symbol_code(clang, whole, target):
    """The pieces of code that the symbols of an ELF file give to every function."""
    functions, marks = {}, []
    for line in run(clang.parent / "llvm-readelf", "-sW", whole).splitlines():
        fields = line.split()
        if len(fields) != 8 or not fields[0][:-1].isdigit() or fields[6] in ("UND", "ABS"):
            continue
        value, size, name = int(fields[1], 16), int(fields[2], 0), fields[7]
        if fields[3] == "FUNC":
            functions[name] = (value & ~(1 if target == "thumb" else 0), size)
        elif re.fullmatch(r"\$[atxd](\..*)?", name):
            marks.append((value, name[1] == "d"))
    marks.sort()
    code = {}
    for name, (start, size) in functions.items():
        # The marks inside the function split it into code and constants.
        inside = [(at, data) for at, data in marks if start < at < start + size]
        pieces, at, data = [], start, False
        for mark, next_data in (*inside, (start + size, False)):
            if not data and at < mark:
                pieces.append((at, mark))
            at, data = mark, next_data
        code[name] = pieces
    return code


def bodies(text):
    """The blocks of every `cfg` in the output, each as a range of addresses."""
    result = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 3 or not all(field.isdigit() for field in fields[:3]):
            continue
        if fields[0] == "0":
            result.append([])
        result[-1].append((int(fields[1]), int(fields[2])))
    return result


def look(tool, image, code, script, *options):
    """The list of functions, and the graph and the details of each function of the source."""
    script.write_text("functions\n" + "".join(f"cfg {pieces[0][0]:#x}\nprovenance {pieces[0][0]:#x}\n" for pieces in code.values()), encoding="utf-8")
    return subprocess.run([str(tool), str(image), *map(str, options), "--script", str(script)], capture_output=True, text=True, check=True)


def compared(target, image, code, text):
    """What is wrong with the functions and bodies that the tool has found."""
    listed = {int(line.split("\t")[0], 16) for line in text.splitlines() if re.match(r"0x[0-9a-f]+\t.*\t(?!plt-stub)\S+\t", line)}
    truth = {pieces[0][0]: name for name, pieces in code.items()}
    problems = [f"{name} is missing" for at, name in truth.items() if at not in listed]
    problems += [f"{at:#x} is no function" for at in sorted(listed - set(truth))]
    data = image.read_bytes()
    found, details = bodies(text), re.findall(r"Incomplete flow: (\w+)", text)
    if len(found) != len(code) or len(details) != len(code):
        return [*problems, f"{len(found)} graphs and {len(details)} details of {len(code)} functions"]
    place = offsets(data)
    for (name, pieces), blocks, open_ in zip(code.items(), found, details):
        outside = [(start, end) for start, end in blocks if not any(first <= start and end <= last for first, last in pieces)]
        if outside:
            problems.append(f"{name} has code at {', '.join(f'{start:#x}-{end:#x}' for start, end in outside)}, but its own is {[(hex(a), hex(b)) for a, b in pieces]}")
        if open_ != "no":
            problems.append(f"{name}: a part of its code is not known")
        if name in CUT or outside:
            continue
        # Everything else in the function has to be fill.
        covered = sorted(blocks)
        for first, last in pieces:
            at = first
            for start, end in (*((s, e) for s, e in covered if first <= s < last), (last, last)):
                rest = data[place(at):place(at) + start - at] if start > at else b""
                rest = re.sub(rb"(?s)^(?:" + FILLER[target] + rb")*", b"", rest)
                if rest:
                    problems.append(f"{name} lacks the code at {start - len(rest):#x}: {rest[:16].hex(' ')}")
                at = max(at, end)
    return problems


def parts(data):
    """Address, size in the file and place in the file of every section or segment."""
    if data[:2] == b"MZ":
        header = int.from_bytes(data[0x3c:0x40], "little")
        count, optional = int.from_bytes(data[header + 6:header + 8], "little"), int.from_bytes(data[header + 20:header + 22], "little")
        wide = data[header + 24:header + 26] == b"\x0b\x02"
        base = int.from_bytes(data[header + 48:header + 56], "little") if wide else int.from_bytes(data[header + 52:header + 56], "little")
        table = [data[at:at + 40] for at in range(header + 24 + optional, header + 24 + optional + 40 * count, 40)]
        return [(base + int.from_bytes(row[12:16], "little"), int.from_bytes(row[16:20], "little"), int.from_bytes(row[20:24], "little")) for row in table]
    wide = data[4] == 2
    size = 8 if wide else 4
    word = lambda at, length: int.from_bytes(data[at:at + length], "little")
    start, entry, count = word(32 if wide else 28, size), word(54 if wide else 42, 2), word(56 if wide else 44, 2)
    return [(word(at + (16 if wide else 8), size), word(at + (32 if wide else 16), size), word(at + (8 if wide else 4), size))
            for at in range(start, start + entry * count, entry) if word(at, 4) == 1]


def offsets(data):
    """Where the file has the byte of an address."""
    known = parts(data)
    return lambda address: next(address - first + place for first, length, place in known if first <= address < first + length)


def texts(tool, image, code, script):
    """What the pseudo-C says about the end of a call and about the result."""
    script.write_text("".join(f"decompile {pieces[0][0]:#x}\n" for pieces in code.values()), encoding="utf-8")
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, image, "--script", script))[1:]
    problems = []
    for name, report in zip(code, reports):
        header = HEADER.search(report)
        returns = re.search(r"(?m)^ *(?:if \(.*\) )?(?:\{ )?return\b", report) is not None
        if name == "broken":
            before, marker, after = report.partition("op_breakpoint()")
            if (not marker or "resume" not in after or "return" not in after or "op_trap()" in report
                    or "__builtin_unreachable" in report or " = " not in before or " = " not in after):
                problems.append(f"the debugger can resume after the breakpoint\n{report}")
        elif "op_breakpoint()" in report:
            problems.append(f"{name}: a terminal trap or padding became a breakpoint\n{report}")
        if name in NEVER and (returns or header is None or header[1] != "void"):
            problems.append(f"{name} never returns, but its text is\n{report}")
        if name in NEVER and name not in ENDING and ENDS not in report:
            problems.append(f"{name}: a call that does not return is not marked\n{report}")
        if name in RETURNING and not returns:
            problems.append(f"{name} returns, but its text is\n{report}")
        if name in ("after_break", "by_pointer", "chosen") and ENDS in report:
            problems.append(f"{name}: nothing proves that its call does not return\n{report}")
        if re.search(r"undecodable|Missing continuation|could not follow", report):
            problems.append(f"{name}: its text knows of code that is none\n{report}")
    return problems + ([] if len(reports) == len(code) else ["not every function has a text"])


def patched(tool, target, image, code, first, directory):
    """The project has to show what a new analysis of the patched file shows. One function returns after its patch, and the
    trap of the other one becomes a break point, which no change of the graph reveals."""
    return [f"{name}: {problem}" for name, pattern, new, fill in (("stopped", r"\s(?:b|jmp|j|b\.w|b\.n)\s", RETURN[target], FILL.get(target, "")),
                                                                 ("trapped", r"\s(?:ud2|brk|trap|unimp)\s", BREAK[target], ""))
            for problem in changed(tool, image, code, first, name, pattern, bytes.fromhex(new), bytes.fromhex(fill), directory)]


def changed(tool, image, code, first, name, pattern, new, fill, directory):
    start, end = code[name][0]
    rows = [line.split("\t") for line in run(tool, image, "listing", f"{start:#x}").splitlines() if line.startswith("0x")]
    inside = [int(row[0], 16) for row in rows if start <= int(row[0], 16) < end]
    data = bytearray(image.read_bytes())
    place = offsets(data)
    at = [int(row[0], 16) for row in rows if int(row[0], 16) in inside and re.search(pattern, f" {row[1]} ")][-1]
    size = next((address for address in inside if address > at), end) - at
    while fill and len(new) < size:
        new += fill
    if len(new) != size:
        return [f"no patch of {size} bytes at {at:#x}"]
    data[place(at):place(at) + size] = new
    other = directory / f"{image.stem}-{name}{image.suffix}"
    other.write_bytes(data)
    script, project = directory / f"{image.stem}-{name}.txt", directory / f"{image.stem}-{name}.mint"
    again = look(tool, other, code, script).stdout
    views = "functions\n" + "".join(f"cfg {pieces[0][0]:#x}\nprovenance {pieces[0][0]:#x}\n" for pieces in code.values())
    script.write_text(f"{views}edit {at:#x} patch {new.hex(' ')}\n{views}undo\n{views}redo\n{views}", encoding="utf-8")
    states = states_of(run(tool, image, "--project", project, "--script", script))
    [before], [after] = states_of(first), states_of(again)
    if len(states) != 4:
        return [f"{len(states)} lists instead of 4"]
    problems = []
    for step, state, right in zip(("the first look", "the patch", "undo", "redo"), states, (before, after, before, after)):
        if state != right:
            line = next((pair for pair in zip(state, right) if pair[0] != pair[1]), ("a missing line", ""))
            problems.append(f"{step} gives {line[0]!r} instead of {line[1]!r}")
    return problems


def states_of(text):
    """The lists of functions in the output, each with the graphs behind it."""
    result, listing = [], False
    for line in text.splitlines():
        row = re.match(r"0x[0-9a-f]+\t", line) is not None
        if row and not listing:
            result.append([])
        listing = row
        if row or re.match(r"\d+ \d+ \d+|Incomplete flow", line):
            result[-1].append(line)
    return result


def check(tool, clang, fixture, target, level, directory):
    directory = directory / f"{target}-{level}"
    directory.mkdir()
    image, code = build(clang, fixture, target, level, directory)
    first, problems = analyzed(tool, target, image, code, directory)
    problems += patched(tool, target, image, code, first, directory)
    if target.startswith("pe") and level != "O0":  # Without optimization the process is in the frame, where a call could change it.
        small = directory / "process"
        small.mkdir()
        (small / "process.c").write_text(PROCESS, encoding="utf-8")
        problems += [f"process.c: {problem}" for problem in analyzed(tool, target, *build(clang, small / "process.c", target, level, small), small)[1]]
    if not target.startswith("pe"):
        small = directory / "table"
        small.mkdir()
        (small / "table.c").write_text(OWN_TABLE, encoding="utf-8")
        problems += [f"table.c: {problem}" for problem in analyzed(tool, target, *build(clang, small / "table.c", target, level, small, "default"), small)[1]]
    return [f"{target} -{level}: {problem}" for problem in problems], len(code)


def analyzed(tool, target, image, code, directory):
    first = look(tool, image, code, directory / "look.txt")
    problems = compared(target, image, code, first.stdout)
    problems += texts(tool, image, code, directory / "texts.txt")
    # A saved analysis is taken as it is, and it is the same.
    project = directory / "saved.mint"
    runs = [look(tool, image, code, directory / "look.txt", "--project", project) for _ in range(2)]
    if runs[0].stdout != first.stdout or runs[1].stdout != first.stdout:
        problems.append("the project does not show what an analysis shows")
    if " analysis: " not in runs[0].stderr or " analysis: " in runs[1].stderr:
        problems.append("the saved analysis is not used again")
    return first.stdout, problems


def breakpoints(tool, clang, directory):
    """BLK-42. Raw inputs without symbols, with and without a complete way back."""
    cases = (
        ("x86-64", "cc b8 07000000 c3", True),
        ("x86-64", "cc 90 c3", True),
        ("x86-32", "cc c3", True),
        ("arm", "700020e1 0700a0e3 1eff2fe1", True),
        ("thumb", "00be 0720 7047", True),
        ("aarch64", "00003ed4 e0008052 c0035fd6", True),
        ("riscv32", "73001000 13057000 67800000", True),
        ("riscv64", "0290 13057000 8280", True),
        ("x86-64", "cc 85ff 7406 b801000000 c3 b802000000 c3", True),
        ("x86-64", "cc 85ff 7406 b801000000 c3 0f", False),  # truncated taken path
        ("x86-64", "cc 85ff 7401 c3 ebfe", False),  # closed loop on just one path
        ("x86-64", "cc cc b801000000 c3", False),
        ("x86-64", "cc 9090 b801000000 c3", False),
        ("x86-64", "cc 0000 c3", False),
        ("x86-64", "cc b801000000", False),
        ("x86-64", "cc 0f0b c3", False),
        ("aarch64", "200020d4 c0035fd6", False),  # another BRK immediate
        ("aarch64", "00003ed4 000040d4 c0035fd6", False),
        ("arm", "700020e1 f000f0e7 1eff2fe1", False),
        ("thumb", "00be 00de 7047", False),
        ("riscv64", "0290 0000 8280", False),
    )
    problems = []
    for n, (arch, raw, resumes) in enumerate(cases):
        image = directory / f"break-{n}.bin"
        image.write_bytes(bytes.fromhex(raw))
        report = run(tool, image, "--raw", arch, "0x1000", "0x1000", "decompile", "0x1000")
        if resumes:
            ok = ("op_breakpoint()" in report and "status: partial" in report and "return" in report
                  and "op_trap()" not in report and "__builtin_unreachable" not in report)
        else:
            ok = "op_breakpoint()" not in report and "op_trap()" in report and "__builtin_unreachable" in report
        if not ok:
            problems.append(f"{arch} {raw} resume={resumes}\n{report}")
    # A debugger can observe the first store. Check ordering and that editing
    # INT3 to NOP and undoing the edit really remove and restore the assumption.
    image, script = directory / "stores.bin", directory / "stores.txt"
    image.write_bytes(bytes.fromhex("c70701000000 cc c70702000000 c3"))
    show = "decompile 0x1000\n"
    script.write_text(f"{show}edit 0x1006 patch 90\n{show}undo\n{show}redo\n{show}", encoding="utf-8")
    result = run(tool, image, "--raw", "x86-64", "0x1000", "0x1000", "--project", directory / "stores.mint", "--script", script)
    reports = result.split("/* Decompilation status: ")[1:]
    if len(reports) != 4:
        problems.append("missing breakpoint edit results")
    for report, marked in zip(reports, (True, False, True, False)):
        events = re.findall(r"= 0x[12];|op_breakpoint\(\)|\breturn;", report)
        expected = ["= 0x1;", "op_breakpoint()", "= 0x2;", "return;"] if marked else ["= 0x1;", "= 0x2;", "return;"]
        if events != expected or not report.startswith("partial" if marked else "complete"):
            problems.append(f"unexpected stores around a breakpoint\n{report}")
    # A return after the symbol's end or at the next entry belongs to neither breakpoint.
    source, image = directory / "bounds.s", directory / "bounds.so"
    source.write_text("""
.text
.globl sized, adjacent, next_function
.type sized, @function
sized: int3
.size sized, .-sized
ret
.type adjacent, @function
adjacent: int3
.type next_function, @function
next_function: ret
""", encoding="utf-8")
    run(clang, "--target=x86_64-linux-android28", "-shared", "-nostdlib", "-fuse-ld=lld", source, "-o", image)
    entries = dict(line.split("\t")[1::-1] for line in run(tool, image, "functions").splitlines() if line.startswith("0x"))
    for name in ("sized", "adjacent"):
        report = run(tool, image, "decompile", entries[name])
        if "op_trap()" not in report or "op_breakpoint()" in report:
            problems.append(f"{name} crossed a boundary\n{report}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only", help="a target, or a target and a level: arm-O2")
    parser.add_argument("--keep", type=Path)
    options = parser.parse_args()
    jobs = [(target, level) for target in NAMED for level in LEVELS if options.only in (None, target, f"{target}-{level}")]
    with tempfile.TemporaryDirectory(prefix="mint-no-return-") as temporary:
        directory = options.keep or Path(temporary)
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda job: check(options.tool.resolve(), options.clang, options.fixture, *job, directory), jobs))
        problems = breakpoints(options.tool.resolve(), options.clang, directory)
    problems += [problem for found, _ in results for problem in found]
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{len(jobs)} images: {sum(count for _, count in results)} functions, {len(problems)} problems")
    return 1 if problems or not jobs else 0


if __name__ == "__main__":
    sys.exit(main())
