"""Conditional instructions of ARM and Thumb (BLK-35), and the `switch` of GCC, which jumps under a condition (BLK-43).

Three parts, for both instruction sets. Random conditional code runs in the interpreter as Mint puts it together, and
once more one instruction at a time. The functions of fixtures/conditional_code.s are recovered, looked at and run here
with known results. fixtures/conditional_code.c is compiled, recovered and compared with what the host makes of it.
The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SHARED = ["-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,-Bsymbolic"]
CONDITIONS = "eq ne hs lo mi pl vs vc hi ls ge lt gt le".split()
MASK = 0xffffffff
VALUES = (0, 1, 2, 3, 4, 5, 6, 7, 8, 11, 100, 0x7fffffff, 0x80000000, 0xffffffff)
OTHERS = (0, 9, 0xfffffff0)


def signed(value):
    return (value & MASK) - ((value & 0x80000000) << 1)


def helper(x, y):
    return x + 2 * y


def again(x, y):
    if signed(x) <= 3:
        return x + y
    return x + 1 + (y if signed(x + 1) > 10 else x)


def label(number, y, other=0):
    return {0: y + 1, 1: y - 7, 2: y ^ 9, 3: ~y}.get(number, other)


# The result of every function of the assembler fixture, and how many choices its text has.
RESULTS = {
    "helper": (helper, 0),
    "early": (lambda x, y: y + 3 if x else 0, 1),
    "tail": (lambda x, y: helper(x, 3) if x != 5 else y, 1),
    "tail_in_frame": (lambda x, y: helper(helper(x, y), 1) if x == 2 else helper(x, y), 1),
    "either": (lambda x, y: x + 1 + y if signed(x) > 7 else 2 * x - 1, 1),
    "again": (again, 2),
    "called": (lambda x, y: (helper(x, 2) if x else 0) + y, 1),
    "long_run": (lambda x, y: y + 69 if x else 0, 3),
    "both_leave": (lambda x, y: y + 1 if signed(x) < 4 else helper(x, 9), 2),
    "jump_behind": (lambda x, y: y + 1 if x != 6 else y + 2, 1),
    "jump_on": (lambda x, y: x if x != 6 else y, 1),
}
# The numbers of the cases as well.
SWITCHES = {
    "row": (lambda x, y: label(x, y), 1, (0, 1, 2, 3)),
    "open_row": (lambda x, y: label(x & 3, y), 0, (0, 1, 2, 3)),
    "framed_row": (lambda x, y: y + helper(x, {0: 1, 1: 5, 3: 7}[x]) if x in (0, 1, 3) else y, 1, (0, 1, 2, 3)),
    "words": (lambda x, y: label(x, y), 1, (0, 1, 2, 3)),
    "holes": (lambda x, y: label({0: 0, 2: 1, 4: 2, 5: 3}.get(x), y, x), 1, (0, 1, 2, 3, 4, 5)),
}


def run(*command, check=True):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=240, check=False)
    if check and result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result


def opposite(condition):
    return CONDITIONS[CONDITIONS.index(condition) ^ 1]


def random_step(rng, mode, condition, last, labels):
    """An instruction with the condition. `last` allows what can only end an `it` block."""
    thumb = mode == "thumb"
    c, wide = condition, ".w" if thumb and rng.random() < 0.3 else ""
    a, b, d = (f"r{rng.choice((0, 1, 2, 3, 5, 6, 7))}" for _ in "abd")
    number, shift, offset, kind = rng.choice((0, 1, 5, 7, 255)), rng.choice((1, 4, 31)), 4 * rng.randrange(8), rng.random()
    if last and kind < 0.10:
        return rng.choice((f"bx{c} lr", f"pop{c} {{r5, pc}}", f"mov{c} pc, lr", f"b{c}{wide} {rng.choice(labels)}", f"b{c}{wide} {rng.choice(labels)}"))
    if last and kind < 0.16:
        return rng.choice((f"bl{c} extern", f"blx{c} r7"))
    if kind < 0.24:
        return rng.choice((f"cmp{c} {a}, #{number}", f"cmp{c} {a}, {b}", f"cmn{c}{'.w' if thumb else ''} {a}, #{number}", f"tst{c} {a}, {b}"))
    if not thumb and kind < 0.28:
        # The last one loads from its own address, as data that is read as code can say. It goes on behind that.
        return rng.choice((f".inst {CONDITIONS.index(condition) << 28 | 0x089f0060:#x}", f"adds{c} {a}, {b}, {d}", f"subs{c} {a}, {b}, #{number}", f"movs{c} {a}, {b}, lsl #{shift}"))
    if kind < 0.60:
        return rng.choice((f"str{c} {a}, [r4, #{offset}]", f"ldr{c} {a}, [r4, #{offset}]", f"ldrb{c} {a}, [r4, #{offset + 1}]", f"strh{c} {a}, [r4, #{offset + 2}]",
                           f"str{c} {a}, [r4], #4", f"ldr{c} {a}, [r4, #-4]!", f"push{c} {{r5, r6}}", f"pop{c} {{r5, r6}}", f"ldrsh{c} {a}, [r4, #{offset}]",
                           f"stm{c} r4!, {{r0, r1, r2}}", f"str{c} {a}, [sp, #{offset}]"))
    return rng.choice((f"mov{c}{wide} {a}, #{number}", f"mov{c} {a}, {b}", f"add{c} {a}, {b}, #{number % 8}", f"sub{c} {a}, {b}, {d}", f"orr{c}{'.w' if thumb else ''} {a}, {b}, {d}",
                       f"uxtb{c} {a}, {b}", f"lsl{c} {a}, {b}, #{shift}", f"mvn{c} {a}, {b}", f"mul{c} {a}, {b}, {a if thumb else d}"))


def random_always(rng):
    a, b, d = (f"r{rng.choice((0, 1, 2, 3, 5, 6))}" for _ in "abd")
    return rng.choice((f"cmp {a}, #{rng.choice((0, 1, 5, 255))}", f"cmp {a}, {b}", f"subs {a}, {b}, {d}", f"ands {a}, {b}", f"adds {a}, {b}, #1", f"mov {a}, {b}", f"str {a}, [r4, #8]",
                       f"ldr {a}, [r4, #12]", f"cmp {a}, {b}"))


def random_function(rng, mode, name):
    """Runs of conditional instructions. Jumps lead out of them, to each other and into their middle."""
    outside, inside = [f".L{name}_{n}" for n in range(3)], [f".L{name}_a{n}" for n in range(2)]
    text, places, condition = [random_always(rng)], [], rng.choice(CONDITIONS)
    for _ in range(rng.randrange(1, 5)):
        text += [random_always(rng) for _ in range(rng.choice((0, 0, 1, 1, 2)))]
        if rng.random() < 0.5:
            condition = rng.choice(CONDITIONS)
        blocks = [rng.randrange(1, 7)] if mode == "arm" else [rng.randrange(1, 5) for _ in range(rng.choice((1, 1, 2)))]
        for length in blocks:
            chosen = [condition if n == 0 or rng.random() < 0.6 else opposite(condition) for n in range(length)]
            if mode == "thumb":
                text.append("it" + "".join("t" if used == condition else "e" for used in chosen[1:]) + " " + condition)
            for n, used in enumerate(chosen):
                text.append(random_step(rng, mode, used, mode == "arm" or n == length - 1, outside + inside))
                if mode == "arm" or n == length - 1:
                    places.append(len(text))
            if rng.random() < 0.3:
                condition = opposite(condition)
    for name in inside:
        at = rng.choice(places) if rng.random() < 0.7 else len(text)
        text.insert(at, f"{name}:")
        places = [place + (place >= at) for place in places]
    text.append("bx lr")
    for n, name in enumerate(outside):
        text += [f"{name}:", f"movs r7, #{n + 40}", "bx lr"]
    return text


def random_source(mode, count, seed):
    rng, mark = random.Random(f"{mode} {seed}"), [".thumb_func"] if mode == "thumb" else []
    lines = [".syntax unified", ".arch armv7-a", ".text", f".{mode}", ".globl extern", ".type extern,%function", *mark, "extern:", "bx lr", ".size extern,.-extern"]
    for n in range(count):
        lines += [f".globl s{n}", f".type s{n},%function", *mark, f"s{n}:", *random_function(rng, mode, f"s{n}"), f".size s{n},.-s{n}"]
    return "\n".join(lines) + "\n"


def sequences(arguments, mode, directory):
    source, image = directory / f"{mode}-random.s", directory / f"{mode}-random.so"
    source.write_text(random_source(mode, arguments.count, arguments.seed), encoding="utf-8")
    run(arguments.clang, "--target=armv7a-linux-androideabi28", *SHARED, source, "-o", image)
    result = run(arguments.oracle, image, arguments.runs, check=False)
    last = result.stdout.splitlines()[-1] if result.stdout else result.stderr[-1500:]
    numbers = [int(n) for n in re.findall(r"\d+", last)]
    functions, joined, alone, calls, returns, *_ = numbers if len(numbers) == 8 else [0] * 8
    # Enough of everything that a wrong rule shows, and nothing is gained when no instructions are put together.
    good = result.returncode == 0 and functions == arguments.count and joined * 5 < alone * 4 and 2 * min(calls, returns) > functions
    return ([] if good else [f"{mode}: random code\n{result.stdout[-1500:]}{result.stderr[-1500:]}"]), f"{mode} random code: {last}"


def reports_of(tool, image, directory, commands, *options):
    """The texts of the `decompile` commands, and what went to the standard error."""
    script = directory / f"{image.stem}.txt"
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    result = run(tool, image, *options, "--script", script)
    return re.split(r"(?m)^(?=/\* Decompilation status: )", result.stdout)[1:], result.stderr


def entries_of(tool, image):
    return {row[1]: row[0] for row in (line.split("\t") for line in run(tool, image, "functions").stdout.splitlines()) if len(row) > 2}


def runnable(report):
    """The recovered function with a stack and the registers of a caller, and without the reads of its tables: this
    program does not have them."""
    text = re.sub(r"(?m)^    uint32_t in_sp;$", "    _Alignas(16) uint64_t entry_stack[64] = {0};\n    uintptr_t in_sp = (uintptr_t)&entry_stack[48];", report)
    text = re.sub(r"(?m)^    (uint32_t in_(?:r\d+|lr));$", r"    \1 = 0x5a5a;", text)
    for name in re.findall(r"(?m)^ *(v\w+) = \*\(uint32_t\*\)\(0x\w+ \+ .*\);$", text):
        if len(re.findall(rf"\b{name}\b", text)) == 2:  # Its declaration and this line.
            text = re.sub(rf"(?m)^ *{name} = .*$", "", text)
    return text


def recovered_results(arguments, directory, stem, reports, values, others):
    """What the recovered functions return when all of them run together."""
    headers = {name: re.search(rf"(?m)^(\w+ {name})\((.*)\) \{{$", report) for name, report in reports.items()}
    missing = [name for name, header in headers.items() if header is None]
    if missing:
        raise RuntimeError(f"no header for {missing}")
    text = "#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n" + "".join(f"{header[1]}({header[2]});\n" for header in headers.values())
    text += "".join(runnable(report) for report in reports.values())
    text += "int main(void) {\n" + "".join(f"    static const uint32_t {name}[] = {{{', '.join(map(str, row))}}};\n" for name, row in (("xs", values), ("ys", others)))
    text += f"    for (unsigned n = 0; n < {len(values) * len(others)}; ++n) {{\n        const uint32_t x = xs[n / {len(others)}], y = ys[n % {len(others)}];\n"
    for name, header in headers.items():
        shown = ", ".join({"a_r0": "x", "a_r1": "y"}.get(part.split()[-1], "0") for part in header[2].split(",") if part != "void")
        text += f"        printf(\"{name} %u %u %u\\n\", x, y, (uint32_t){name}({shown}));\n"
    source = directory / f"{stem}.c"
    source.write_text(text + "    }\n    return 0;\n}\n", encoding="utf-8")
    run(arguments.compiler, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", source, "-o", source.with_suffix(".out"))
    return [(name, int(x), int(y), int(result)) for name, x, y, result in map(str.split, run(source.with_suffix(".out")).stdout.splitlines())]


def left_open(report):
    """What the report leaves open, besides the parameters of functions that nobody declared."""
    return [reason for reason in re.findall(r"(?m)^/\* (?:partial|incomplete|unsupported)\S*: (.*)$", report) if not reason.startswith("Call signature is inferred from the code of the callee")]


def choices(report):
    return len(re.findall(r"\bif \(| \? ", report))


def cases(report):
    found = re.search(r"switch \(.*\) \{ /\* proven table indices \*/", report)
    return tuple(sorted(int(n) for n in re.findall(r"(?m)^ *case (\d+)ULL:", report))) if found else ()


def written(arguments, mode, form, directory):
    """The assembler fixture. In a program the tables hold their addresses, in a library the loader corrects them."""
    problems, stem = [], f"{mode}-{form}"
    image, rows = directory / f"{stem}.so", {**RESULTS, **{name: row[:2] for name, row in (SWITCHES if mode == "arm" else {}).items()}}
    run(arguments.clang, "--target=armv7a-linux-gnueabi", "-x", "assembler-with-cpp", *(["-DTHUMB"] if mode == "thumb" else []), FIXTURES / "conditional_code.s", "-nostdlib",
        "-fuse-ld=lld", *(["-shared", "-Wl,-Bsymbolic,-z,notext"] if form == "shared" else ["-static", "-Wl,-e,helper"]), "-o", image)
    entries = entries_of(arguments.tool, image)
    if missing := [name for name in rows if name not in entries]:
        return [f"{stem}: no function {missing}"], 0
    commands, project = [f"decompile {entries[name]}" for name in rows], ["--project", directory / f"{stem}.mint"]
    texts, log = reports_of(arguments.tool, image, directory, commands, *project)
    reports = dict(zip(rows, texts))
    if len(texts) != len(rows) or " analysis: " not in log:
        return [f"{stem}: {len(texts)} of {len(rows)} functions have a report\n{log}"], 0
    for name, report in reports.items():
        wanted = SWITCHES[name][2] if name in SWITCHES else ()
        if left_open(report) or choices(report) != rows[name][1] or cases(report) != wanted:
            problems.append(f"{stem} {name}: {choices(report)} choices and the cases {cases(report)}, expected {rows[name][1]} and {wanted}\n{report}")
    [side], _ = reports_of(arguments.tool, image, directory, [f"decompile {entries['one_side']}"])
    if side.count("/* Missing conditional successor */") != 1 or "return" not in side or "control-flow AST" in side:
        problems.append(f"{stem}: one way goes on\n{side}")
    if mode == "arm":
        [row], _ = reports_of(arguments.tool, image, directory, [f"decompile {entries['comes_back']}"])
        if "proven table indices" in row or not left_open(row):
            problems.append(f"{stem}: nothing limits this row\n{row}")
    if problems:
        return problems, 0
    for name, x, y, result in recovered_results(arguments, directory, stem, reports, VALUES, OTHERS):
        if result != rows[name][0](x, y) & MASK:
            problems.append(f"{stem} {name}({x:#x}, {y:#x}) returns {result:#x}, expected {rows[name][0](x, y) & MASK:#x}\n{reports[name]}")

    # The saved analysis is used and says the same.
    again, log = reports_of(arguments.tool, image, directory, commands, *project)
    if again != texts or " analysis: " in log:
        problems.append(f"{stem}: another result from the saved project\n{log}")
    saved = run(arguments.saved, "--saved", image, check=False)
    if saved.returncode:
        problems.append(f"{stem}: saved analysis\n{saved.stdout[-1500:]}{saved.stderr[-1500:]}")
    if mode == "arm" and form == "static":  # In a library the loader corrects both addresses, and each is an entry at once.
        listed, first = {int(address, 16) for address in entries_of(arguments.tool, image).values()}, int(entries["names"], 16) + 28
        if first in listed or first + 12 not in listed:
            problems.append(f"{stem}: of the pieces at {first:#x} and {first + 12:#x} only the second one is a function, but {[hex(at) for at in listed if at >= first]} are")
    if mode == "arm":
        problems += edited(arguments, stem, image, entries, reports, directory, project)
    return problems, len(reports)


def edited(arguments, stem, image, entries, reports, directory, project):
    """A lower limit and another entry change the cases, and undoing that brings them back."""
    problems = []
    limit, table = int(entries["words"], 16), int(entries["words"], 16) + 12
    first, second = int(entries["row"], 16), "decompile " + entries["row"]
    # cmp r0,#2 and then the second entry in the place of the first.
    word = next(line.split("\t")[1] for line in run(arguments.tool, image, "listing", hex(first)).stdout.splitlines() if line.startswith(hex(first)))
    if "cmp" not in word:
        problems.append(f"{stem}: `row` starts with {word}")
    texts, _ = reports_of(arguments.tool, image, directory, [f"edit {first:#x} patch 02 00 50 e3", second, "undo", second, f"edit {limit:#x} patch 02 00 50 e3",
                                                            f"decompile {limit:#x}", "undo", f"decompile {limit:#x}"], *project)
    if len(texts) != 4 or cases(texts[0]) != (0, 1, 2) or texts[1] != reports["row"] or cases(texts[2]) != (0, 1, 2) or texts[3] != reports["words"]:
        problems.append(f"{stem}: a lower limit\n" + "\n".join(texts))
    # The branch to the first label becomes one to the second: the row itself is code.
    branch = first + 12
    texts, _ = reports_of(arguments.tool, image, directory, [f"edit {branch:#x} patch 04 00 00 ea", second, "undo", second], *project)
    if len(texts) != 2 or texts[0] == reports["row"] or cases(texts[0]) != (0, 1, 2, 3) or texts[1] != reports["row"]:
        problems.append(f"{stem}: another entry (table at {table:#x})\n" + "\n".join(texts))
    return problems


def compiled(arguments, mode, level, directory):
    """The C fixture against what the host makes of it."""
    problems, stem, fixture = [], f"{mode}-{level}", FIXTURES / "conditional_code.c"
    image = directory / f"{stem}.so"
    run(arguments.clang, "--target=armv7a-linux-androideabi28", "-mthumb" if mode == "thumb" else "-marm", f"-{level}", *SHARED, fixture, "-o", image)
    names = dict(re.findall(r"(?m)^(?:KEPT )?int (\w+)\((.*)\) \{", fixture.read_text(encoding="utf-8")))
    entries = entries_of(arguments.tool, image)
    texts, _ = reports_of(arguments.tool, image, directory, [f"decompile {entries[name]}" for name in names])
    reports = dict(zip(names, texts))
    listing = "".join(run(arguments.tool, image, "listing", entries[name]).stdout for name in names)
    # What the fixture is for. In ARM code the compiler jumps around a call at the end.
    for what, pattern in (("return", r"\sbx(?:eq|ne|lt|ge|gt|le|mi|pl) lr"), *((("call at the end", r"\sb(?:eq|ne|lt|ge|gt|le|mi|pl)(?:\.w)? 0x\w+\t(?:helper|third)"),
                                                                                         ("frame that goes away", r"\spopeq \{.*pc\}")) if mode == "thumb" else ())):
        if not re.search(pattern, listing):
            problems.append(f"{stem}: no {what} under a condition in the code\n{listing}")
    for name, report in reports.items():
        if left_open(report):
            problems.append(f"{stem} {name}: {left_open(report)}\n{report}")
    if problems or len(reports) != len(names):
        return problems or [f"{stem}: {len(reports)} reports"], 0
    source = directory / f"{stem}-host.c"
    calls = "".join(f"        printf(\"{name} %u %u %u\\n\", x, y, (unsigned){name}((int)x, (int)y{', 0' if 'int c' in names[name] else ''}));\n" for name in names)
    source.write_text(f"#include <stdio.h>\n#include \"{fixture}\"\nint main(void) {{\n    static const unsigned xs[] = {{{', '.join(map(str, VALUES))}}}, ys[] = {{{', '.join(map(str, VALUES))}}};\n"
                      f"    for (unsigned n = 0; n < {len(VALUES) ** 2}; ++n) {{\n        const unsigned x = xs[n / {len(VALUES)}], y = ys[n % {len(VALUES)}];\n{calls}    }}\n    return 0;\n}}\n",
                      encoding="utf-8")
    run(arguments.compiler, "-O1", "-fwrapv", "-w", source, "-o", source.with_suffix(".out"))
    right = [(name, int(x), int(y), int(result)) for name, x, y, result in map(str.split, run(source.with_suffix(".out")).stdout.splitlines())]
    for wanted, found in zip(right, recovered_results(arguments, directory, stem, reports, VALUES, VALUES), strict=True):
        if wanted != found:
            problems.append(f"{stem} {found[0]}({found[1]:#x}, {found[2]:#x}) returns {found[3]:#x}, expected {wanted[3]:#x}\n{reports[found[0]]}")
    return problems, len(reports)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path); parser.add_argument("oracle", type=Path); parser.add_argument("saved", type=Path)
    parser.add_argument("compiler"); parser.add_argument("clang", type=Path)
    parser.add_argument("--only", choices=("random", "written", "compiled")); parser.add_argument("--keep", type=Path)
    parser.add_argument("--count", type=int, default=1200); parser.add_argument("--runs", type=int, default=16); parser.add_argument("--seed", type=int, default=35)
    arguments = parser.parse_args()
    arguments.tool, arguments.oracle, arguments.saved = (path.resolve() for path in (arguments.tool, arguments.oracle, arguments.saved))
    jobs = [(kind, mode, *more) for mode in ("arm", "thumb") for kind, *more in ((sequences,), (written, "shared"), (written, "static"), *((compiled, level) for level in ("O1", "O2", "Os")))]
    if arguments.only:
        jobs = [job for job in jobs if job[0] is {"random": sequences, "written": written, "compiled": compiled}[arguments.only]]
    with tempfile.TemporaryDirectory(prefix="mint-conditional-") as temporary, ThreadPoolExecutor(4) as pool:
        directory = arguments.keep or Path(temporary)
        results = list(pool.map(lambda job: job[0](arguments, *job[1:], directory), jobs))
    problems = [problem for found, _ in results for problem in found]
    for problem in problems[:12]:
        print(f"conditional code: {problem[:3000]}", file=sys.stderr)
    for _, what in results:
        if isinstance(what, str):
            print(what)
    print(f"{sum(what for _, what in results if isinstance(what, int))} recovered functions executed, {len(problems)} problems")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
