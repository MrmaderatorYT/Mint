"""Paths that decode the same bytes from different addresses (BLK-21).

A jump can land inside an instruction that another path, or another function, runs as a whole, and both then run into
the same code again. Every block has to keep the way it leaves by. So the recovered functions run here for all
arguments and have to return what the assembly returns. The images are only read.
"""

from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOOL, COMPILER, CLANG = sys.argv[1:4]
SHARED = ["-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,-Bsymbolic"]
# LONG loads a large constant. From its label on, the same bytes load 5.
SOURCE = """
{syntax}
.text
.globl meet, outer, inner, either, other
{types}
meet:                           # two ways through one function
        {start}
        {zero} .Lmeet
        LONG .Lmeet
        ADD 1
        {ret}
outer:                          # its last block ends with a jump, and `inner` decoded the middle of it
        {start}
        {zero} 3f
        {jump} 2f
inner:  {jump} .Louter
2:      LONG .Louter
        ADD 2
        {jump} 3f
        {gap}
3:      ADD 3
        {ret}
either:                         # the same with a branch at the end
        {start}
        {zero} 3b
        {jump} 4f
other:  {jump} .Leither
4:      LONG .Leither
        ADD 4
        {second} 3b
        {ret}
"""
# The C library jumps behind the prefix while the program has one thread. `inc` keeps the count, `cmpxchg` takes a lock.
LOCKED = """
.globl count, take
.type count,@function
.type take,@function
count:  {second} 1f
        .byte 0xf0
1:      incl ({first})
        movl ({first}), %eax
        ret
take:   movl $1, %ecx
        xorl %eax, %eax
        {second} 1f
        .byte 0xf0
1:      cmpxchgl %ecx, ({first})
        jne 2f
        movl $7, %eax
2:      ret
"""
X86 = {"syntax": "", "type": "@function", "long": r".byte 0xb8\n\1: .byte 0x6a, 0x05, 0x58, 0x90", "add": r"addl $\1, %eax", "ret": "ret", "jump": "jmp",
       "gap": ".fill 32, 1, 0xcc", "zero": "testl %eax, %eax\n        je"}  # push 5; pop eax; nop
TARGETS = {
    "x86_64": (["--target=x86_64-linux-android28"], 0x9058056a, ("a_rdi", "a_rsi"),
               {**X86, "start": "movl %edi, %eax", "second": "testl %esi, %esi\n        je"}),
    # No compiler passes an argument in `ebx`, so it stays a value from outside.
    "x86_32": (["--target=i686-linux-android28"], 0x9058056a, ("in_ebx", "a_edx"),
               {**X86, "start": "movl %ebx, %eax", "second": "testl %edx, %edx\n        je"}),
    "thumb": (["--target=armv7a-linux-androideabi28", "-mthumb"], 0x205, ("a_r0", "a_r1"),  # movw r0, #0x205 and movs r0, #5
              {"syntax": ".syntax unified\n.thumb", "type": "%function", "long": r".inst.n 0xf240\n\1: .inst.n 0x2005", "add": r"adds r0, #\1",
               "ret": "bx lr", "jump": "b", "gap": ".fill 16, 2, 0xbf00", "start": "", "zero": "cmp r0, #0\n        beq", "second": "cmp r1, #0\n        beq"}),
    "riscv64": (["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d", "-mno-relax"], 0x4515a000, ("a_a0", "a_a1"),  # and c.li a0, 5
                {"syntax": "", "type": "@function", "long": r"lui a0, 0x4515a\n        .set \1, . - 2", "add": r"addi a0, a0, \1", "ret": "ret", "jump": "j",
                 "gap": ".fill 16, 2, 1", "start": "", "zero": "beqz a0,", "second": "beqz a1,"}),
}
NAMES, X86_NAMES = ("meet", "outer", "inner", "either", "other"), ("count", "take")
CASES = [(x, y) for x in (0, 1, 7) for y in (0, 1, 9)]


def expected(name, x, y, constant):
    """The result, and what is in memory that held `x` before."""
    after = 3 if y == 0 else 0
    result = {"meet": (constant if x else 5) + 1, "outer": (constant + 2 if x else 0) + 3, "inner": 5 + 2 + 3,
              "either": constant + 4 + after if x else 3, "other": 5 + 4 + after, "count": x + 1, "take": x or 7}[name]
    return result, {"count": x + 1, "take": x or 1}.get(name, x)


def run(*command):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=120, check=False)
    if result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result.stdout


def build(target, directory):
    flags, _, _, code = TARGETS[target]
    x86 = target.startswith("x86")
    text = SOURCE.format(**code, types="\n".join(f".type {name},{code['type']}" for name in NAMES))
    if x86:
        text += LOCKED.format(first="%rdi" if target == "x86_64" else "%ebx", second=code["second"])
    source, image = directory / f"{target}.s", directory / f"{target}.so"
    source.write_text(re.sub(r"ADD (\d)", code["add"], re.sub(r"LONG (\S+)", code["long"], text)), encoding="utf-8")
    run(CLANG, *flags, *SHARED, source, "-o", image)
    symbols = dict(reversed(line.split()[:2]) for line in run(TOOL, image, "functions").splitlines() if line.startswith("0x"))
    script = directory / f"{target}.txt"
    names = [*NAMES, *(X86_NAMES if x86 else ())]
    script.write_text("".join(f"decompile {symbols[name]}\n" for name in names), encoding="utf-8")
    # A function without usable C ends the script; the ones behind it have no report then.
    result = subprocess.run([TOOL, str(image), "--script", str(script)], capture_output=True, text=True, timeout=120, check=False)
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", result.stdout)[1:]
    return dict(zip(names, reports)), names


def main():
    problems, executed = [], 0
    with tempfile.TemporaryDirectory(prefix="mint-overlap-") as temporary:
        for target, (_, constant, registers, _) in TARGETS.items():
            directory = Path(temporary)
            reports, names = build(target, directory)
            bodies, calls, order = "", "", []
            for name in names:
                text = reports.get(name, "no report")
                header = re.search(r"(?m)^\w+ \w+\((.*)\) \{$", text)
                if not text.startswith("/* Decompilation status: complete */") or header is None:
                    problems.append(f"{target} {name}:\n{text}")
                    continue
                if name in X86_NAMES and target == "x86_32":
                    continue  # Its pointers do not hold an address of this process.
                first = "(uintptr_t)&memory" if name in X86_NAMES else "x"
                values = dict(zip(registers, (first, "y")))
                for register, value in values.items():
                    text = re.sub(rf"(?m)^    (\w+) {register};$", rf"    \1 {register} = {value};", text)
                bodies += text
                shown = ", ".join(values.get(part.split()[-1], "0") for part in header[1].split(",") if part != "void")
                calls += f"    memory = x; {{ unsigned result = {name}({shown}); printf(\"%u %u\\n\", result, memory); }}\n"
                order.append(name)
            program = directory / f"{target}.c"
            program.write_text("#include <stdbool.h>\n#include <stdint.h>\n#include <stdio.h>\nstatic uint32_t memory;\nstatic uintptr_t x, y;\n" + bodies +
                               "int main(void) {\n  static const unsigned cases[][2] = {" + ", ".join(f"{{{x}, {y}}}" for x, y in CASES) + "};\n" +
                               f"  for (unsigned i = 0; i < {len(CASES)}; ++i) {{\n    x = cases[i][0]; y = cases[i][1];\n" + calls + "  }\n  return 0; }\n", encoding="utf-8")
            run(COMPILER, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", program, "-o", program.with_suffix(".out"))
            lines = iter(run(program.with_suffix(".out")).splitlines())
            for x, y in CASES:
                for name in order:
                    got, wanted = tuple(map(int, next(lines).split())), expected(name, x, y, constant)
                    if got != wanted:
                        problems.append(f"{target} {name}({x}, {y}): {got} instead of {wanted}\n{reports[name]}")
            executed += len(order)
    print(f"{executed} recovered functions executed, {len(problems)} problems")
    for problem in problems[:6]:
        print(f"overlapping code: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
