"""Functions that end with a jump to another one (BLK-14, BLK-29).

Such a jump is a call and a return in one. In an image without symbols and without unwind data only the code shows that:
something calls the target, or a table names it, and in front of the jump the frame is gone. Then the body ends there, or it
would own the code of the other function too, with its arguments and its variables. Without that proof the code stays in the
body, because it can be the end that several functions share.

The compiled functions have to own the code that the symbols of the same image give them. The ones written by hand say
which code they own. A project has to give the same when it is opened again, a patch has to give what an analysis of the
patched file gives, and a saved analysis with other bodies is refused. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sys
import tempfile

from function_results_test import LEVELS, TARGETS
from no_return_test import NAMED, analyzed, build, changed, symbol_code
from semantic_differential_test import run

# Nobody calls them, so nothing says that they are functions. On AArch64 the start of a frame is a hint, and they share the code.
PARTS = {"first": ("second", "third")}
# In a PE file a pointer into the code of a function can be one of its labels.
WINDOWS_PARTS = {**PARTS, "one": ("halved",)}
NOP = {"aarch64": "1f2003d5", "pe64_arm": "1f2003d5", "arm": "00f020e3", "thumb": "00bf", "riscv64": "0100", "riscv32": "0100"}

# FRAME makes a frame and saves the link register, END gives both back, DROP only the stack, and LAST returns out of the frame.
# SAVE and BACK do the same as FRAME and LAST, but on AArch64 not with the instruction that is a hint. ADDRESS is the address of
# a function as a result.
ARM = {"WORK": "add r0, r0, #1", "CALL": "bl {0}", "JUMP": "b {0}", "WHEN_ZERO": "cmp r0, #0\n beq {0}", "RETURN": "bx lr",
       "FRAME": "push {{r4, lr}}", "END": "pop {{r4, lr}}", "DROP": "add sp, sp, #8", "LAST": "pop {{r4, pc}}"}
INTEL = {"WORK": "addl $1, %eax", "CALL": "call {0}", "JUMP": "jmp {0}", "WHEN_ZERO": "testl %eax, %eax\n je {0}", "RETURN": "ret"}
WRITTEN = {
    "arm": (["--target=armv7a-linux-androideabi28", "-marm"], {**ARM, "CALL_POINTER": "adr r3, {0}\n blx r3", "ADDRESS": "adr r0, {0}"}),
    "thumb": (["--target=armv7a-linux-androideabi28", "-mthumb"], {**ARM, "CALL_POINTER": "adr.w r3, {0}\n adds r3, #1\n blx r3",
                                                                       "ADDRESS": "adr.w r0, {0}\n adds r0, #1"}),
    "aarch64": (["--target=aarch64-linux-android28"],
                {"WORK": "add w0, w0, #1", "CALL": "bl {0}", "JUMP": "b {0}", "WHEN_ZERO": "cbz w0, {0}", "RETURN": "ret", "FRAME": "stp x29, x30, [sp, #-16]!",
                 "END": "ldp x29, x30, [sp], #16", "DROP": "add sp, sp, #16", "LAST": "ldp x29, x30, [sp], #16\n ret", "CALL_POINTER": "adr x8, {0}\n blr x8",
                 "ADDRESS": "adr x0, {0}", "SAVE": "str x30, [sp, #-16]!", "BACK": "ldr x30, [sp], #16\n ret"}),
    "riscv64": (["--target=riscv64-linux-gnu", "-march=rv64gc", "-mabi=lp64d", "-mno-relax"],
                {"WORK": "addiw a0, a0, 1", "CALL": "jal {0}", "JUMP": "j {0}", "WHEN_ZERO": "beqz a0, {0}", "RETURN": "ret", "FRAME": "addi sp, sp, -16\n sd ra, 8(sp)",
                 "END": "ld ra, 8(sp)\n addi sp, sp, 16", "DROP": "addi sp, sp, 16", "LAST": "ld ra, 8(sp)\n addi sp, sp, 16\n ret", "CALL_POINTER": "lla t1, {0}\n jalr t1",
                 "ADDRESS": "lla a0, {0}"}),
    "x86_64": (["--target=x86_64-linux-android28"], {**INTEL, "FRAME": "pushq %rbx", "END": "popq %rbx", "LAST": "popq %rbx\n ret", "CALL_POINTER": "leaq {0}(%rip), %rcx\n call *%rcx",
                                                      "ADDRESS": "leaq {0}(%rip), %rax"}),
    "x86_32": (["--target=i686-linux-android28"], {**INTEL, "FRAME": "pushl %ebx", "END": "popl %ebx", "LAST": "popl %ebx\n ret"}),
}
# Name, code, and the other pieces that belong to the body.
PIECES = [
    ("called", "WORK / RETURN", ()),
    ("called_by_pointer", "WORK / WORK / RETURN", ()),
    ("start", "FRAME / CALL called / CALL_POINTER called_by_pointer / CALL twice / CALL next / CALL next_too / CALL next_again / "
              "CALL next_alone / CALL next_behind / LAST", ()),
    ("leaves", "FRAME / CALL called / END / JUMP called", ()),
    ("leaves_at_once", "JUMP called", ()),
    ("leaves_sometimes", "WHEN_ZERO called / WORK / RETURN", ()),
    ("leaves_in_two_ways", "WHEN_ZERO called / FRAME / CALL twice / END / JUMP twice", ()),
    ("leaves_for_pointer", "WORK / JUMP called_by_pointer", ()),
    # Only a word in the data has its address, and that word is not used.
    ("named", "WORK / WORK / WORK / RETURN", ()),
    ("leaves_for_named", "WORK / WORK / JUMP named", ()),
    # Only code has its address, and only its own code leads to the function that jumps back to it.
    ("gives_address", "ADDRESS named_by_code / RETURN", ()),
    ("named_by_code", "SAVE / CALL called_back / BACK", ()),
    ("called_back", "WHEN_ZERO named_by_code / WORK / RETURN", ()),
    # It ends where the next function starts, although it also jumps there.
    ("runs_on", "WHEN_ZERO next / WORK", ()),
    ("next", "WORK / WORK / RETURN", ()),
    # These two have no jump at all. The second one gives its frame back with its last instruction.
    ("runs_on_without_jump", "WORK / WORK", ()),
    ("next_alone", "WORK / WORK / RETURN", ()),
    ("runs_on_behind_frame", "FRAME / CALL called / END", ()),
    ("next_behind", "WORK / WORK / RETURN", ()),
    # Nothing says that these two go on in the next function.
    ("ends_with_call", "CALL called", ()),
    ("next_too", "WORK / WORK / RETURN", ()),
    ("ends_with_frame", "FRAME / CALL called / WORK", ()),
    ("next_again", "WORK / WORK / RETURN", ()),
    ("keeps_frame", "FRAME / CALL called / JUMP called", ("called",)),
    ("keeps_frame_sometimes", "FRAME / CALL called / WHEN_ZERO called / LAST", ("called",)),
    ("forgets_link", "FRAME / CALL called / DROP / JUMP called", ("called",)),
    ("shares_end", "FRAME / CALL called / JUMP end", ("end",)),
    ("shares_end_too", "FRAME / CALL twice / WORK / JUMP end", ("end",)),
    ("end", "WORK / LAST", None),
    ("shares_part", "WORK / JUMP part", ("part",)),
    ("shares_part_too", "WHEN_ZERO part / RETURN", ("part",)),
    ("part", "WORK / WORK / RETURN", None),
    # Its own start is no other function, although something calls it.
    ("twice", "FRAME / CALL called / END / WHEN_ZERO twice / RETURN", ()),
]
# The callee takes its argument off the stack, so the frame is gone behind the call.
CLEANED = [("takes_argument", "TAKE", ()), ("gives_argument", "GIVE takes_argument / JUMP called", ()), ("gives_too_much", "GIVE called / JUMP called", ("called",))]


def written(clang, target, directory):
    """An image of the pieces, and the code that belongs to every function in it."""
    flags, words = WRITTEN[target]
    words = {"SAVE": words["FRAME"], "BACK": words["LAST"], **words}
    rows = [row for row in PIECES if target not in ("x86_64", "x86_32") or row[0] != "forgets_link"]
    if target == "x86_32":
        words = {**words, "TAKE": "movl 4(%esp), %eax\n ret $4", "GIVE": "pushl $5\n call {0}"}
        rows += CLEANED
    text = [".text", *([".syntax unified"] if "arm" in flags[0] else []), *([".thumb"] if target == "thumb" else [])]
    for name, code, parts in rows:
        lines = []
        for step in code.split(" / "):
            word, *names = step.split()
            if word not in words:
                continue
            lines.append(" " + words[word].format(*names))
        text += [*([" .p2align 2"] if not name.startswith("next") else []),
                 *([f" .globl {name}"] if parts is not None and not name.startswith(("called", "named", "next", "twice", "takes_argument")) else []),
                 *([" .thumb_func"] if target == "thumb" else []), f" .type {name},%function", f"{name}:", *lines, f" .size {name}, .-{name}"]
    text += [" .data", " .p2align 3", " .globl names", "names:", f" .{'quad' if '64' in target else 'long'} named", " .size names, .-names"]
    source, whole, image = directory / "written.s", directory / "written-symbols.so", directory / "written.so"
    source.write_text("\n".join(text) + "\n", encoding="utf-8")
    run(clang, *flags, "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,-Bsymbolic", source, "-o", whole)
    run(clang.parent / "llvm-strip", "--strip-all", whole, "-o", image)
    code = symbol_code(clang, whole, target)
    if "ADDRESS" not in words:  # Then nothing names these functions, and the code of one belongs to who jumps there.
        owner = {"leaves_for_pointer": ("called_by_pointer",), "called_by_pointer": None, "named_by_code": None, "called_back": None}
        rows = [(name, code_, owner.get(name, parts)) for name, code_, parts in rows]
    return image, {name: [*code[name], *(piece for part in parts for piece in code[part])] for name, _, parts in rows if parts is not None}


def check(arguments, target, level, directory):
    directory = directory / f"{target}-{level}"
    directory.mkdir()
    if level == "written":
        image, code = written(arguments.clang, target, directory)
        first, problems = analyzed(arguments.tool, target, image, code, directory)
        cut = [problem for problem in problems if re.match(r"ends_with_\w+: its text knows of code that is none\n(?s:.*)Missing continuation", problem)]
        problems = [problem for problem in problems if problem not in cut] + (["a function goes on in the next one"] if len(cut) != 2 else [])
        # The jumps say no more about them than their address does.
        for name, evidence in (("named", "relocation\tcandidate"), ("named_by_code", "address\tcandidate")):
            row = next((line for line in first.splitlines() if line.startswith(f"{code[name][0][0]:#x}\t")), "") if name in code else evidence
            if not row.endswith(evidence):
                problems.append(f"{name}: listed as {row!r}")
    else:
        image, code = build(arguments.clang, arguments.fixture, target, level, directory)
        shared = []
        for name, parts in (WINDOWS_PARTS if target.startswith("pe") else PARTS).items():
            shared += [f"{code[part][0][0]:#x} is no function" for part in parts] if target in ("aarch64", "pe64_arm") else []
            code[name] = [*code[name], *(piece for part in parts for piece in code.pop(part))]
        first, problems = analyzed(arguments.tool, target, image, code, directory)
        problems = [problem for problem in problems if problem not in shared]
        # Without its only call `late` belongs to the function that jumps there. Without the end of its frame `framed` keeps
        # the code that it jumps to.
        nop = bytes.fromhex(NOP.get(target, "90"))
        for name, pattern in (("calls_late", r"\s(?:bl|call|jal)\s"), ("framed", r"\s(?:pop\S*\s|ld[pr]\s.*\], |addi?\s+[re]?sp\b|mov\s+sp\b)")):
            problems += [f"{name}: {problem}" for problem in changed(arguments.tool, image, code, first, name, pattern, nop, nop, directory)]
    # Bodies that no analysis finds.
    problems += [f"saved analysis: {line}" for line in run(arguments.oracle, image).splitlines() if line.startswith("problem: ")]
    return [f"{target} -{level}: {problem}" for problem in problems], len(code)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("oracle", type=Path)
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only", help="a target, or a target and a level: arm-O2, arm-written")
    parser.add_argument("--keep", type=Path)
    arguments = parser.parse_args()
    arguments.tool, arguments.oracle = arguments.tool.resolve(), arguments.oracle.resolve()
    jobs = [(target, level) for target in NAMED for level in (*LEVELS, *(["written"] if target in WRITTEN else [])) if arguments.only in (None, target, f"{target}-{level}")]
    with tempfile.TemporaryDirectory(prefix="mint-leaving-") as temporary, ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda job: check(arguments, *job, arguments.keep or Path(temporary)), jobs))
    problems = [problem for found, _ in results for problem in found]
    for problem in problems[:40]:
        print(f"leaving jumps: {problem[:1500]}", file=sys.stderr)
    print(f"{len(jobs)} images: {sum(count for _, count in results)} functions, {len(problems)} problems")
    return bool(problems) or not jobs


if __name__ == "__main__":
    sys.exit(main())
