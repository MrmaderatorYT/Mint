"""Pieces of functions that the linker moves because of a fault of the processor (BLK-86).

On a Cortex-A53 an `adrp` in the last two words of a page and two loads or stores behind it can read from a wrong
address. So the linker moves the last of them and puts a jump there in its place, and one back behind it. On a Cortex-A8
a Thumb jump that lies across the end of a page can go astray, and the linker leads it through a jump of its own. The
symbol table gives such a piece the name of a function. The text of each function has to be the one that the same source
gives without this option, whatever the name is and also without symbols. The images are only read.
"""

import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from semantic_differential_test import run

A53 = """
    .macro function name, space
    .globl \\name
    .type \\name, %function
    .p2align 12
    .space \\space
\\name:
    .endm
    .macro done name
    .size \\name, . - \\name
    .endm

    .text
    function loads, 0xff8
    adrp x8, table
    ldr x9, [x0]
    ldr x8, [x8, :lo12:table]
    add x0, x8, x9
    ret
    done loads

    function stores, 0xff4
    add x2, x1, x1, lsl #1
    adrp x8, kept
    str x1, [x0]
    str x2, [x8, :lo12:kept]
    mov x0, x2
    ret
    done stores

    function last, 0xff8
    adrp x8, kept
    str x1, [x0]
    str x1, [x8, :lo12:kept]
    ret
    done last

    function loops, 0xff4
    mov x9, xzr
1:  adrp x8, table
    ldr x10, [x0], #8
    ldr x8, [x8, :lo12:table]
    madd x9, x9, x8, x10
    subs x1, x1, #1
    b.ne 1b
    mov x0, x9
    ret
    done loops

    function chooses, 0xff4
    cbz x1, 2f
    adrp x8, table
    ldr x9, [x0]
    ldr x8, [x8, :lo12:table]
    cmp x8, x9
    b.eq 2f
    mul x0, x8, x9
    ret
2:  mov x0, xzr
    ret
    done chooses

    function calls, 0xff4
    stp x29, x30, [sp, #-16]!
    adrp x8, table
    ldr x0, [x0]
    ldr x1, [x8, :lo12:table]
    bl loads
    add x0, x0, #1
    ldp x29, x30, [sp], #16
    ret
    done calls

    .data
    .p2align 3
table: .quad 3, 5
kept: .quad 0
"""
# The last jump of each function lies across the end of a page and leads to code of the page that ends there.
A8 = """
    .syntax unified
    .macro function name, place
    .org \\place
    .globl \\name
    .type \\name, %function
\\name:
    .endm
    .macro done name
    .size \\name, . - \\name
    .endm

    .text
    .p2align 12
    .thumb
    .thumb_func
    function sums, 0xff0
    movs r2, #0
1:  ldr r3, [r0], #4
    adds r2, r2, r3
    nop
    subs.w r1, r1, #1
    bne.w 1b
    mov r0, r2
    bx lr
    done sums

    .thumb_func
    function finds, 0x1ff0
    cbz r1, 2f
1:  ldr r3, [r0], #4
    cmp r3, #0
    beq 2f
    subs.w r1, r1, #1
    b.w 1b
2:  mov r0, r1
    bx lr
    done finds

    .thumb_func
    function mixes, 0x2f00
    subs r0, r0, r1
    eors r0, r1
    bx lr
    done mixes

    .thumb_func
    function sends, 0x2ff4
    ldr r1, [r0, #4]
    ldr r0, [r0]
    nop
    subs.w r1, r1, #3
    b.w mixes
    done sends

    .arm
    function folds, 0x3f00
    add r0, r0, r1
    eor r0, r0, r1, lsl #5
    bx lr
    done folds

    .thumb
    .thumb_func
    function calls, 0x3fee
    push {r4, lr}
    mov r4, r0
    ldr r0, [r4]
    ldr r1, [r4, #4]
    nop
    nop
    subs.w r1, r1, #1
    blx folds
    adds r0, r0, r4
    pop {r4, pc}
    done calls
"""
# How many pieces there are, the start of their names from `lld`, and the names of GNU `ld`. The piece that leads to
# `folds` is called, so it is a function of its own.
TARGETS = {
    "aarch64": (A53, "aarch64-linux-android28", "--fix-cortex-a53-843419", 6, "__CortexA53843419_", ("e843419@0002_00000011_{:x}", "__erratum_835769_veneer_{:d}"), None),
    "arm": (A8, "armv7a-linux-androideabi28", "--fix-cortex-a8", 4, "__CortexA8657417_", (), "folds"),
}


def symbols(clang, image):
    rows = (line.split() for line in run(clang.parent / "llvm-readelf", "-sW", image).splitlines())
    return {row[7]: int(row[1], 16) & ~1 for row in rows if len(row) == 8 and row[3] == "FUNC"}


def shown(text, called, pieces):
    """The code alone. A value has the name of the place that computes it, so a moved one has another."""
    text = re.sub(r"(?s)/\*.*?\*/", "", text)
    if called:
        text = re.sub("|".join(rf"\b(?:{name}|sub_{address:x})\b" for name, address in pieces.items()), called, text)
    names = {}
    text = re.sub(r"\b[vj][0-9a-f]+(?:_\w+)?\b", lambda match: names.setdefault(match[0], f"value{len(names)}"), text)
    return [line.strip() for line in text.splitlines() if line.strip()]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool"); parser.add_argument("clang", type=Path)
    parser.add_argument("--keep", type=Path)
    arguments = parser.parse_args()
    problems, moved, files, compared = [], 0, 0, 0
    with tempfile.TemporaryDirectory(prefix="mint-moved-") as temporary:
        directory = arguments.keep or Path(temporary)
        for target, (source, triple, option, count, start, others, called) in TARGETS.items():
            code = directory / f"{target}.s"
            code.write_text(source, encoding="utf-8")
            run(arguments.clang, f"--target={triple}", "-c", code, "-o", code.with_suffix(".o"))
            # The compiler asks for this option for every AArch64 library, so the linker is called without it.
            link = [arguments.clang.parent / "ld.lld", "-shared", "-Bsymbolic", "--image-base=0x100000", "--section-start=.data=0x200000", code.with_suffix(".o")]
            images = {label: directory / f"{target}-{label}.so" for label in ("plain", "lld", "stripped", *(f"ld{number}" for number in range(len(others))))}
            run(*link, "-o", images["plain"])
            run(*link, option, "-o", images["lld"])
            places = symbols(arguments.clang, images["plain"])
            found = symbols(arguments.clang, images["lld"])
            pieces = {name: address for name, address in found.items() if name.startswith(start)}
            if len(pieces) != count or {name: address for name, address in found.items() if name not in pieces} != places:
                sys.exit(f"moved code: {target}: the linker moved {sorted(pieces)} for {sorted(places)}")
            for number, name in enumerate(others):
                renames = [f"--redefine-sym={old}={name.format(place)}" for place, old in enumerate(sorted(pieces))]
                run(arguments.clang.parent / "llvm-objcopy", *renames, images["lld"], images[f"ld{number}"])
            run(arguments.clang.parent / "llvm-strip", "--strip-all", "-o", images["stripped"], images["lld"])
            script = directory / f"{target}.txt"
            script.write_text("".join(f"decompile {place:#x}\n" for place in places.values()), encoding="utf-8")
            moved, files = moved + len(pieces), files + len(images)
            expected = {}
            for label, image in images.items():
                starts = {int(line.split("\t")[0], 16): line.split("\t")[1] for line in run(arguments.tool, image, "functions").splitlines() if line.startswith("0x")}
                extra = {address: name for address, name in starts.items() if address not in places.values()}
                known = {address: f"sub_{address:x}" if label == "stripped" else name for name, address in pieces.items()}
                if set(places.values()) - set(starts) or set(extra.items()) - set(known.items()) or len(extra) != (called is not None and label != "plain"):
                    problems.append(f"{target} {label}: the functions are {starts}")
                reports = re.split(r"(?m)^(?=/\* Decompilation status: )", run(arguments.tool, image, "--script", script))[1:]
                for name, text in zip(places, reports, strict=True):
                    lines = shown(text, called, pieces)
                    if label == "stripped" and target == "arm":
                        lines = [re.sub(rf"\bsub_{places['mixes']:x}\b", "mixes", line) for line in lines]
                    compared += label != "plain"
                    if lines != expected.setdefault(name, lines):
                        problems.append(f"{target} {label} {name}:\n{text}\ninstead of\n" + "\n".join(expected[name]))
    print(f"{moved} moved pieces, {files} images, {compared} functions compared, {len(problems)} problems")
    for problem in problems[:8]:
        print(f"moved code: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
