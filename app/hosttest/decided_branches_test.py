"""Conditional jumps that the code right before them decides (BLK-32).

Obfuscated code jumps over bytes that are no code with a condition that always holds. Mint must not read those bytes,
and has to say which jumps it decided. A condition that only arithmetic decides stays open, and so does a jump that
something else leads into. The recovered functions run here and have to return what the assembly returns.

Random code checks the decisions themselves: the interpreter runs it and must never go the way that was ruled out.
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

SHARED = ["-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,-Bsymbolic"]
# `t` is a register of its own, `x` the argument, and the result takes the place of `x`.
SOURCE = """
{syntax}
.text
{types}
always:                         # taken, over bytes that are no code
        {start}
        {clear}
        {if_zero} 1f
        {junk}
1:      ADD 1
        {ret}
pair:                           # one of the two is always taken
        {start}
        {if_x_zero} 1f
        {if_x} 1f
        {junk}
1:      ADD 2
        {ret}
never:                          # the target is no code
        {start}
        {clear}
        {if_not_zero} 1f
        ADD 3
        {ret}
1:      {junk}
number:                         # 5 is not above 7
        {start}
        {if_five_above_seven} 1f
        ADD 4
        {ret}
1:      {junk}
even:                           # only arithmetic says that x * (x + 1) is even
        {start}
        {if_odd_product} 1f
        ADD 5
        {ret}
1:      SET 0
        {ret}
entered:                        # `t` is not always 0 at the second test
        {start}
        {clear}
        {if_x_zero} 2f
        {one}
        {jump} 3f
2:      {clear}
3:      {if_zero} 4f
        SET 6
        {ret}
4:      SET 7
        {ret}
again:                          # only the way that is always taken at first leads back
        {start}
        {clear}
1:      {if_zero} 2f
        SET 8
        {ret}
2:      {if_x_zero} 3f
        {one}
        {jump} 1b
3:      SET 10
        {ret}
behind:                         # in Thumb code conditional instructions stand in front of the first jump, and none behind it
        {start}
        {if_x_zero_in_block} 2f
        {one}
        {if_zero} 1f
        ADD 11
        {ret}
2:      SET 12
        {ret}
1:      {junk}
beside:                         # in ARM code an instruction with the same condition stands in front of the jump
        {start}
        {clear}
        {if_zero_beside} 1f
        {junk}
1:      ADD 13
        {ret}
outer:                          # `inner` jumps in between
        {clear}
.Lmiddle:
        {if_zero} 1f
        SET 8
        {ret}
1:      SET 9
        {ret}
inner:
        {start}
        {copy}
        {jump} .Lmiddle
"""
X86 = {"syntax": "", "type": "@function", "add": r"addl $\1, %eax", "set": r"movl $\1, %eax", "ret": "ret", "jump": "jmp", "junk": ".byte 0xe8, 0x0f",
       "clear": "xorl %ecx, %ecx", "one": "movl $1, %ecx", "copy": "movl %eax, %ecx", "if_zero": "testl %ecx, %ecx\n        je",
       "if_not_zero": "testl %ecx, %ecx\n        jne", "if_x_zero": "testl %eax, %eax\n        je", "if_x": "jne",
       "if_five_above_seven": "movl $5, %ecx\n        cmpl $7, %ecx\n        ja",
       "if_odd_product": "leal 1(%eax), %ecx\n        imull %eax, %ecx\n        testb $1, %cl\n        jne"}
ARM = {"add": r"add r0, r0, #\1", "set": r"mov r0, #\1", "ret": "bx lr", "jump": "b", "start": "", "copy": "mov r3, r0", "type": "%function",
       "if_zero": "cmp r3, #0\n        beq", "if_not_zero": "cmp r3, #0\n        bne", "if_x_zero": "cmp r0, #0\n        beq", "if_x": "bne"}
TARGETS = {
    "aarch64": (["--target=aarch64-linux-android28"], "a_x0", "e8 03 00 2a",  # mov w8, w0
                {"syntax": "", "type": "%function", "add": r"add w0, w0, #\1", "set": r"mov w0, #\1", "ret": "ret", "jump": "b", "junk": ".word 0", "start": "",
                 "clear": "mov w8, #0", "one": "mov w8, #1", "copy": "mov w8, w0", "if_zero": "cbz w8,", "if_not_zero": "cbnz w8,",
                 "if_x_zero": "cmp w0, #0\n        b.eq", "if_x": "b.ne", "if_five_above_seven": "mov w8, #5\n        cmp w8, #7\n        b.hi",
                 "if_odd_product": "add w8, w0, #1\n        mul w8, w8, w0\n        tbnz w8, #0,"}),
    "arm": (["--target=armv7a-linux-androideabi28", "-marm"], "a_r0", "00 30 a0 e1",  # mov r3, r0
            {**ARM, "syntax": ".syntax unified", "if_zero_beside": "cmp r3, #0\n        moveq r2, #1\n        beq", "junk": ".word 0xffffffff", "clear": "eor r3, r3, r3", "one": "mov r3, #1",
             "if_five_above_seven": "mov r3, #5\n        cmp r3, #7\n        bhi", "if_odd_product": "add r3, r0, #1\n        mul r3, r3, r0\n        tst r3, #1\n        bne"}),
    "thumb": (["--target=armv7a-linux-androideabi28", "-mthumb"], "a_r0", "03 00",  # movs r3, r0
              {**ARM, "syntax": ".syntax unified\n.thumb", "junk": ".short 0xffff, 0xffff", "clear": "movs r3, #0", "one": "movs r3, #1",
               "if_five_above_seven": "movs r3, #5\n        cmp r3, #7\n        bhi",
               "if_x_zero_in_block": "cmp r0, #0\n        itt ne\n        movne r2, #1\n        cmpne r2, #0\n        beq", "if_odd_product": "adds r3, r0, #1\n        muls r3, r0, r3\n        lsls r3, r3, #31\n        bne"}),
    "riscv64": (["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d", "-mno-relax"], "a_a0", "aa 87",  # mv a5, a0
                {"syntax": "", "type": "@function", "add": r"addiw a0, a0, \1", "set": r"li a0, \1", "ret": "ret", "jump": "j", "junk": ".word 0xffffffff", "start": "",
                 "clear": "li a5, 0", "one": "li a5, 1", "copy": "mv a5, a0", "if_zero": "beqz a5,", "if_not_zero": "bnez a5,", "if_x_zero": "beqz a0,",
                 "if_x": "bnez a0,", "if_five_above_seven": "li a5, 5\n        li a4, 7\n        bltu a4, a5,",
                 "if_odd_product": "addiw a5, a0, 1\n        mulw a5, a5, a0\n        andi a5, a5, 1\n        bnez a5,"}),
    "x86_64": (["--target=x86_64-linux-android28"], "a_rdi", "85 ff",  # testl %edi, %edi
               {**X86, "start": "movl %edi, %eax", "if_odd_product": X86["if_odd_product"].replace("(%eax)", "(%rax)")}),
    "x86_32": (["--target=i686-linux-android28"], "a_stack0", "85 c0", {**X86, "start": "movl 4(%esp), %eax"}),  # testl %eax, %eax
}
for _, _, _, words in TARGETS.values():
    words.setdefault("if_x_zero_in_block", words["if_x_zero"])
    words.setdefault("if_zero_beside", words["if_zero"])
RESULTS = {"always": lambda x: x + 1, "pair": lambda x: x + 2, "never": lambda x: x + 3, "number": lambda x: x + 4, "even": lambda x: x + 5,
           "entered": lambda x: 6 if x else 7, "again": lambda x: 8 if x else 10, "behind": lambda x: x + 11 if x else 12, "beside": lambda x: x + 13,
           "outer": lambda x: 9, "inner": lambda x: 8 if x else 9}
DECIDED = {"always": "always", "pair": "always", "never": "never", "number": "never", "behind": "never", "beside": "always"}
VALUES = (0, 1, 7, 0x10001)
REPORT = re.compile(r"(?m)^/\* Jumps whose condition never changes: (0x[0-9a-f]+) (always|never)\. ")

CONDITIONS = {"x86": "o no b ae e ne be a s ns p np l ge le g".split(), "arm": "eq ne hs lo mi pl vs vc hi ls ge lt gt le".split()}


def run(*command, check=True):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=240, check=False)
    if check and result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result


def script(tool, image, directory, commands, *options):
    """The reports of the `decompile` commands, and what went to the standard error."""
    path = directory / f"{image.stem}.txt"
    path.write_text("\n".join(commands) + "\n", encoding="utf-8")
    result = run(tool, image, *options, "--script", path)
    return re.split(r"(?m)^(?=/\* Decompilation status: )", result.stdout)[1:], result.stderr


def random_x86(rng, wide):
    names = {1: ("al", "cl", "dl", "ah", "ch"), 2: ("ax", "cx", "dx"), 4: ("eax", "ecx", "edx"), 8: ("rax", "rcx", "rdx")}
    size = rng.choice((1, 2, 4, 4, 4, 8) if wide else (1, 2, 4, 4, 4))
    suffix, condition = {1: "b", 2: "w", 4: "l", 8: "q"}[size], rng.choice(CONDITIONS["x86"])
    a, b = (f"%{rng.choice(names[size])}" for _ in "ab")
    number = f"${rng.choice((0, 1, 5, 7, 127, -1, -128))}"
    byte, middle = f"%{rng.choice(names[1][:3])}", max(size, 2)
    large = {2: "w", 4: "l", 8: "q"}[middle]
    c, d = (f"%{rng.choice(names[middle])}" for _ in "cd")
    return rng.choice([f"mov{suffix} {number}, {a}", f"mov{suffix} {number}, {a}", f"mov{suffix} {b}, {a}", f"xor{suffix} {a}, {a}", f"sub{suffix} {a}, {a}"] +
                      [f"{op}{suffix} {rng.choice((number, b))}, {a}" for op in ("xor", "sub", "add", "and", "or", "cmp", "test", "adc", "sbb", "cmp")] +
                      [f"{op}{suffix} {a}" for op in ("inc", "dec", "neg", "not")] + [f"{op}{suffix} ${rng.choice((1, 3, 7))}, {a}" for op in ("shl", "shr", "sar")] +
                      [f"test{suffix} {a}, {a}", f"set{condition} {byte}", f"cmov{condition}{large} {c}, {d}", f"movzb{large} {byte}, {d}", f"movsb{large} {byte}, {d}",
                       f"imul{large} {c}, {d}", "leal 1({0}), %edx".format("%rax" if wide else "%eax")]), f"j{rng.choice(CONDITIONS['x86'])}"


def random_aarch64(rng):
    kind, condition = rng.choice("wwx"), rng.choice(CONDITIONS["arm"])
    a, b, c = (f"{kind}{rng.choice((8, 9, 10))}" for _ in "abc")
    number, small, shift = rng.choice((0, 1, 5, 7, 255)), rng.randrange(8), rng.choice((1, 4, 31))
    w, v = f"w{a[1:]}", f"w{b[1:]}"
    code = rng.choice([f"mov {a}, #{number}", f"mov {a}, #{number}", f"mov {a}, {b}", f"eor {a}, {a}, {a}", f"cmp {a}, #{number}", f"cmp {a}, {b}", f"cmn {a}, #{number}",
                       f"tst {a}, {b}", f"tst {a}, #1", f"mvn {a}, {b}", f"neg {a}, {b}", f"negs {a}, {b}", f"mul {a}, {b}, {c}", f"cset {a}, {condition}",
                       f"csel {a}, {b}, {c}, {condition}", f"csinc {a}, {b}, {c}, {condition}", f"csneg {a}, {b}, {c}, {condition}", f"uxtb {w}, {v}", f"sxtb {a}, {v}",
                       f"ubfx {a}, {b}, #{small}, #4", f"ccmp {a}, #{small}, #{small}, {condition}", f"ccmp {a}, {b}, #{small + 8}, {condition}"] +
                      [f"{op} {a}, {b}, {rng.choice((c, f'#{number}'))}" for op in ("add", "sub", "adds", "subs")] +
                      [f"{op} {a}, {b}, {c}" for op in ("and", "ands", "orr", "eor", "bic", "bics", "adcs", "sbcs")] + [f"{op} {a}, {b}, #{shift}" for op in ("lsl", "lsr", "asr")])
    return code, rng.choice([f"b.{condition}", f"b.{condition}", f"cbz {a},", f"cbnz {a},", f"tbz {a}, #{small},", f"tbnz {a}, #{small},"])


def random_arm(rng):
    a, b, c = (f"r{rng.randrange(4)}" for _ in "abc")
    condition, s, number, shift = rng.choice(CONDITIONS["arm"]), rng.choice(("", "s")), rng.choice((0, 1, 5, 7, 255)), rng.choice((1, 4, 31))
    second = rng.choice((c, f"#{number}", f"{c}, lsl #{shift}", f"{c}, asr #{shift}"))
    code = rng.choice([f"mov{s} {a}, #{number}", f"mov{s} {a}, #{number}", f"mov{s} {a}, {b}", f"mvn{s} {a}, {second}", f"eor{s} {a}, {a}, {a}", f"mul{s} {a}, {b}, {c}",
                       f"uxtb {a}, {b}", f"sxtb {a}, {b}", f"mov{condition} {a}, #{number}", f"add{condition} {a}, {b}, #{number}"] +
                      [f"{op} {a}, {second}" for op in ("cmp", "cmn", "tst", "teq", "cmp")] + [f"{op}{s} {a}, {b}, #{shift}" for op in ("lsl", "lsr", "asr")] +
                      [f"{op}{s} {a}, {b}, {second}" for op in ("add", "sub", "rsb", "adc", "sbc", "and", "orr", "eor", "bic")])
    return code, f"b{condition}"


def random_thumb(rng):
    a, b = (f"r{rng.randrange(4)}" for _ in "ab")
    condition, number, shift = rng.choice(CONDITIONS["arm"]), rng.choice((0, 1, 5, 7)), rng.choice((1, 4, 31))
    code = rng.choice([f"movs {a}, #{number}", f"movs {a}, #{number}", f"mov {a}, {b}", f"cmp {a}, #{number}", f"cmp {a}, {b}", f"tst {a}, {b}", f"mvns {a}, {b}",
                       f"rsbs {a}, {b}, #0", f"muls {a}, {b}, {a}", f"uxtb {a}, {b}", f"sxtb {a}, {b}", f"adds {a}, {b}, #{number}", f"subs {a}, {b}, #{number}",
                       f"ands {a}, {b}, #{number}", f"it {condition}\n        mov{condition} {a}, #{number}", f"it {condition}\n        cmp{condition} {a}, #{number}"] +
                      [f"{op} {a}, {b}" for op in ("adds", "subs", "ands", "orrs", "eors", "bics", "adcs", "sbcs")] + [f"{op} {a}, {b}, #{shift}" for op in ("lsls", "lsrs", "asrs")])
    return code, rng.choice([f"b{condition}", f"b{condition}", f"b{condition}", f"cbz {a},", f"cbnz {a},"])


def random_riscv64(rng):
    a, b, c = (rng.choice(("a0", "a1", "a2", "zero")) for _ in "abc")
    a = a if a != "zero" else "a3"
    number, shift = rng.choice((0, 1, 5, 7, -1, 255)), rng.choice((1, 4, 31))
    code = rng.choice([f"li {a}, {number}", f"li {a}, {number}", f"mv {a}, {b}", f"xor {a}, {a}, {a}", f"seqz {a}, {b}", f"snez {a}, {b}", f"sext.w {a}, {b}", f"neg {a}, {b}",
                       f"not {a}, {b}"] + [f"{op} {a}, {b}, {number}" for op in ("addi", "addiw", "xori", "andi", "ori", "slti", "sltiu")] +
                      [f"{op} {a}, {b}, {shift}" for op in ("slli", "srli", "srai", "slliw", "srliw", "sraiw")] +
                      [f"{op} {a}, {b}, {c}" for op in ("add", "addw", "sub", "subw", "xor", "and", "or", "slt", "sltu", "mul")])
    return code, rng.choice([f"{op} {b}, {c}," for op in ("beq", "bne", "blt", "bge", "bltu", "bgeu")] + [f"{op} {a}," for op in ("beqz", "bnez", "bltz", "bgez", "blez", "bgtz")])


def random_source(target, count, seed):
    rng, code = random.Random(f"{target} {seed}"), TARGETS[target][3]
    make = {"x86_64": lambda: random_x86(rng, True), "x86_32": lambda: random_x86(rng, False), "aarch64": lambda: random_aarch64(rng), "arm": lambda: random_arm(rng),
            "thumb": lambda: random_thumb(rng), "riscv64": lambda: random_riscv64(rng)}[target]
    text = [code["syntax"], ".text"]
    for n in range(count):
        length = rng.randrange(2, 12)
        jumps = sorted({at for at in range(1, length) if rng.random() < 0.2} | {length})
        body = [[f"        {make()[0]}"] for _ in range(length + 1)]
        outside = []
        for at in jumps:
            # To a block of its own, or further down in the same code. Never right behind a jump.
            inside = [to for to in range(at + 2, length + 1) if to - 1 not in jumps]
            label = f".L{n}_{at}"
            if inside and rng.random() < 0.4:
                body[rng.choice(inside)].insert(0, f"{label}:")
            else:
                outside += [f"{label}: {code['ret']}"]
            body[at - 1].append(f"        {make()[1]} {label}")
        text += [f".globl s{n}", f".type s{n},{code['type']}", f"s{n}:", *(line for part in body for line in part), f"        {code['ret']}", *outside, f".size s{n}, . - s{n}"]
    return "\n".join(text) + "\n"


def link(arguments, target, name, text, directory):
    source, image = directory / f"{name}.s", directory / f"{name}.so"
    source.write_text(text, encoding="utf-8")
    run(arguments.clang, *TARGETS[target][0], *SHARED, source, "-o", image)
    return image


def program(target, reports):
    """The recovered functions, and calls that print their results."""
    register, bodies, calls = TARGETS[target][1], "", ""
    for name, text in reports.items():
        header = re.search(rf"(?m)^\w+ {name}\((.*)\) \{{$", text)
        shown = ", ".join("x" if part.split()[-1] == register else "0" for part in header[1].split(",") if part != "void")
        bodies += text
        calls += f"        printf(\"{name} %x %x\\n\", x, (uint32_t){name}({shown}));\n"
    return ("#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\n" + bodies + "int main(void) {\n    static const uint32_t values[] = {" + ", ".join(map(str, VALUES)) +
            f"}};\n    for (unsigned n = 0; n < {len(VALUES)}; ++n) {{\n        const uint32_t x = values[n];\n" + calls + "    }\n    return 0;\n}\n")


def fixture(arguments, target, directory):
    problems, (_, _, patch, code) = [], TARGETS[target]
    text = SOURCE.format(**code, types="\n".join(f".globl {name}\n.type {name},{code['type']}" for name in RESULTS))
    image = link(arguments, target, target, re.sub(r"SET (\d+)", code["set"], re.sub(r"ADD (\d+)", code["add"], text)), directory)
    symbols = dict(reversed(line.split()[:2]) for line in run(arguments.tool, image, "functions").stdout.splitlines() if line.startswith("0x"))
    commands, project = [f"decompile {symbols[name]}" for name in RESULTS], ["--project", directory / f"{target}.mint"]
    texts, log = script(arguments.tool, image, directory, commands, *project)
    reports = dict(zip(RESULTS, texts))
    if len(texts) != len(RESULTS):
        return [f"{target}: {len(texts)} of {len(RESULTS)} functions have a report"], 0
    if " analysis: " not in log:
        problems.append(f"{target}: the first opening did not analyze the file")
    jumps = {}
    for name, report in reports.items():
        found = [match.groups() for match in REPORT.finditer(report)]
        jumps[name] = found[0][0] if found else None
        if not report.startswith("/* Decompilation status: complete */") or [way for _, way in found] != ([DECIDED[name]] if name in DECIDED else []):
            problems.append(f"{target} {name}: decided {found}\n{report}")
        if re.search(r"(?m)\) \{\n *\}", report):
            problems.append(f"{target} {name}: an empty choice\n{report}")
    if not re.search(r"\bif \(| \? ", reports["even"]):
        problems.append(f"{target}: `even` has no condition\n{reports['even']}")

    # The listing and the details of the function say it too.
    for name, way in DECIDED.items():
        row = run(arguments.tool, image, "listing", jumps[name]).stdout.splitlines()[0]
        details = run(arguments.tool, image, "provenance", symbols[name]).stdout
        if not row.endswith(f"\t{way} taken") or f"Jumps whose condition never changes: 1 ({jumps[name]} {way})" not in details or "Incomplete flow: no" not in details:
            problems.append(f"{target} {name}: {row}\n{details}")

    # The saved analysis has the same jumps, and is used.
    again, log = script(arguments.tool, image, directory, commands, *project)
    if again != texts or " analysis: " in log:
        problems.append(f"{target}: another result from the saved project\n{log}")
    forged = run(arguments.oracle, "--saved", image, check=False)
    if forged.returncode:
        problems.append(f"{target}: saved analysis\n{forged.stdout[-1500:]}{forged.stderr[-1500:]}")
    # Another value in front of the jump, or a function that begins at it, opens the other way. Undoing that closes it.
    function, first = commands[0], int(symbols["always"], 16)
    if code["start"]:
        first = int(next(line for line in run(arguments.tool, image, "listing", symbols["always"]).stdout.splitlines()[1:]).split()[0], 16)
    edited, _ = script(arguments.tool, image, directory, [function, f"edit {first:#x} patch {patch}", function, "undo", function,
                                                        f"edit {jumps['always']} function code", function, "undo", function], *project)
    if len(edited) != 5 or edited[0] != edited[2] or edited[0] != edited[4] or any(REPORT.search(edited[n]) for n in (1, 3)):
        problems.append(f"{target}: edits in front of a decided jump\n" + "\n".join(edited))

    source = directory / f"{target}.c"
    source.write_text(program(target, reports), encoding="utf-8")
    run(arguments.compiler, "-std=gnu11", "-O1", "-w", source, "-o", source.with_suffix(".out"))
    for line in run(source.with_suffix(".out")).stdout.splitlines():
        name, x, result = line.split()
        if int(result, 16) != RESULTS[name](int(x, 16)):
            problems.append(f"{target} {name}({x}) returns {result}\n{reports[name]}")
    return problems, len(reports)


def sequences(arguments, target, directory):
    image = link(arguments, target, f"{target}-random", random_source(target, arguments.count, arguments.seed), directory)
    result = run(arguments.oracle, image, *([arguments.runs] if arguments.runs else []), check=False)
    last = result.stdout.splitlines()[-1] if result.stdout else result.stderr[-1500:]
    numbers = [int(n) for n in re.findall(r"\d+", last)]
    # Enough of both kinds that a wrong rule shows.
    always, never, still_open, _, unread, _, _ = numbers if len(numbers) == 7 else [0] * 7
    good = result.returncode == 0 and min(always, never, still_open) >= arguments.count // 20 and unread == 0
    return ([] if good else [f"{target}: random code\n{result.stdout[-1500:]}{result.stderr[-1500:]}"]), last


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool")
    parser.add_argument("oracle")
    parser.add_argument("compiler")
    parser.add_argument("clang")
    parser.add_argument("--only", choices=TARGETS)
    parser.add_argument("--count", type=int, default=4000, help="random sequences for each target")
    parser.add_argument("--seed", default="1")
    parser.add_argument("--runs", help="runs of each sequence")
    parser.add_argument("--keep", type=Path)
    arguments = parser.parse_args()
    problems = []
    with tempfile.TemporaryDirectory(prefix="mint-decided-") as temporary, ThreadPoolExecutor(4) as pool:
        directory = arguments.keep or Path(temporary)
        targets = [target for target in TARGETS if arguments.only in (None, target)]
        random_code = pool.map(lambda target: sequences(arguments, target, directory), targets)
        for target, (found, executed) in zip(targets, pool.map(lambda target: fixture(arguments, target, directory), targets)):
            problems += found
            print(f"{target}: {executed} recovered functions executed, {len(found)} problems")
        for target, (found, line) in zip(targets, random_code):
            problems += found
            print(f"{target} random code: {line}")
    for problem in problems[:6]:
        print(f"decided branches: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
