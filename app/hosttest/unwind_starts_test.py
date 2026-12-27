"""Functions that only the unwind table of an ARM library names (BLK-46).

The table says where functions start, also in a file without symbols. It does not say whether their code is ARM or Thumb,
and an entry that does not unwind can stand where the code of a file ends or where data begins. The library is linked from
three files, all in one mode or the first one in its own. The file with symbols is the truth: without them every function with an
entry has to be found, none may be invented, and the code has to be read in the right mode. A saved project has to give the
same list from the saved analysis. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from address_entries_test import listed
from function_results_test import LEVELS, SHARED
from semantic_differential_test import run

MODES = {"arm": ("-marm", "-marm"), "thumb": ("-mthumb", "-mthumb"), "arm_thumb": ("-marm", "-mthumb"), "thumb_arm": ("-mthumb", "-marm")}
EXPORTED = ("first", "ends", "second")
# How each of the others is found. An entry that unwinds proves a function, and one that does not only names an address.
FOUND = {("unwind", "proven"): ("alone_calls", "alone_guard", "alone_behind", "alone_loop", "alone_pairs", "alone_goto", "held"),
         ("address", "candidate"): ("alone_leaf", "alone_choice", "alone_copy"),
         ("relocation", "candidate"): ("held_leaf", "held_behind"),
         ("initializer", "proven"): ("held_first", "held_last"),
         ("call-target", "proven"): ("from_label",)}
# These files start at a function that the unwind table has in the others.
STARTED = ("O1", "Os")


def build(clang, fixture, mode, level, sections, directory):
    """The library with and without symbols, and the address of every function in it."""
    stem = f"{mode}-{level}{'-sections' if sections else ''}"
    whole, image, objects = directory / f"{stem}-symbols.so", directory / f"{stem}.so", []
    flags = ["--target=armv7a-linux-androideabi28", f"-{level}", "-fexceptions", "-fno-rtti", "-ffreestanding", "-w", *(["-ffunction-sections"] if sections else [])]
    for part, choice in enumerate((*MODES[mode], MODES[mode][1]), 1):
        objects.append(directory / f"{stem}-{part}.o")
        run(clang, *flags, *(flag for flag in SHARED if not flag.startswith("-Wl") and flag not in ("-shared", "-nostdlib")), choice,
            f"-DPART={part}", "-c", "-x", "c++", fixture, "-o", objects[-1])
    run(clang, flags[0], *SHARED, "-nostdlib", *(["-Wl,-e,enters"] if level in STARTED else []), *objects, "-o", whole)
    run(clang.parent / "llvm-strip", "--strip-all", whole, "-o", image)
    symbols = {name: int(address, 16) for address, kind, name in re.findall(r"(?m)^(\w+) (\w) (\S+)$", run(clang.parent / "llvm-nm", whole)) if kind in "tTwWvV"}
    entries = {int(value, 16) for value in re.findall(r"FunctionAddress: 0x(\w+)", run(clang.parent / "llvm-readelf", "-u", whole))}
    return image, whole, {name: address & ~1 for name, address in symbols.items() if not name.startswith(("words", "$"))}, symbols["words1"], entries


def code(tool, image, addresses, directory):
    """The lifted code of each function, without its name."""
    script = directory / f"{image.stem}-code.txt"
    script.write_text("".join(f"ir {address:#x}\n" for address in addresses), encoding="utf-8")
    return [text.split("(", 1)[1] for text in re.split(r"(?m)^(?=\S+  \(\d+ machine insns)", run(tool, image, "--script", script))[1:]]


def check(tool, clang, fixture, job, directory):
    mode, level, sections = job
    image, whole, truth, words, entries = build(clang, fixture, mode, level, sections, directory)
    text = run(tool, image, "functions")
    functions = {address: row for address, row in listed(text).items() if row[0] != "plt-stub"}
    # The linker joins neighbours that unwind alike when each function has a section of its own.
    wanted = {name: found for found, names in FOUND.items() for name in names}
    wanted["enters"] = ("entry-point" if level in STARTED else "unwind", "proven")
    problems = [f"{name} has no entry in the table" for name in (*EXPORTED, *wanted) if truth[name] not in entries and not sections]
    problems += [f"{name} is missing" for name in truth if truth[name] not in functions and (truth[name] in entries or name in EXPORTED)]
    problems += [f"{address:#x} is no function, but it is listed by {functions[address][0]}" for address in sorted(set(functions) - set(truth.values()))]
    problems += [f"the words at {words:#x} have no entry in the table"] if words not in entries else []
    for name, found in wanted.items():
        # Nobody knows that `stops` does not return, so the code in front of alone_behind seems to run into it.
        either = (found, ("unwind", "tail-exit")) if name == "alone_behind" else (found,)
        if truth[name] in entries and functions.get(truth[name], found) not in either:
            problems.append(f"{name} is listed by {functions[truth[name]]}")
    if problems:
        return len(functions), problems
    # Without an entry nothing tells where the function behind `ends` starts, and its last call seems to come back.
    names = [name for name in truth if truth[name] in functions and (name != "ends" or truth["alone_behind"] in entries)]
    known = [truth[name] for name in names]
    for name, ours, theirs in zip(names, code(tool, image, known, directory), code(tool, whole, known, directory)):
        if ours != theirs:
            problems.append(f"{name} has other code than with symbols\n{ours}\ninstead of\n{theirs}")
    project = directory / f"{image.stem}.mint"
    for step in ("the new project", "the saved project"):
        if run(tool, image, "--project", project, "functions") != text:
            problems.append(f"{step} has another list")
    if "mode=restored" not in run(tool, image, "--project", project, "summary"):
        problems.append("the saved analysis is not used")
    return len(functions), problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool"); parser.add_argument("clang", type=Path); parser.add_argument("fixture", type=Path)
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mint-unwind-starts-") as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)

        def one(job):
            name = "-".join(map(str, job))
            try:
                found, problems = check(args.tool, args.clang, args.fixture, job, directory)
            except (RuntimeError, SystemExit, subprocess.SubprocessError) as error:
                found, problems = 0, [str(error)[-1500:]]
            return found, [f"{name} {problem}" for problem in problems]

        jobs = [(mode, level, sections) for mode in MODES for level in LEVELS for sections in (False, True) if args.only in f"{mode}-{level}-{sections}"]
        with ThreadPoolExecutor(4) as pool:
            rows = list(pool.map(one, jobs))
    problems = [problem for row in rows for problem in row[1]]
    print(f"{len(rows)} images, {sum(row[0] for row in rows)} functions found, {len(problems)} problems")
    for problem in problems[:12]:
        print(f"unwind starts: {problem}", file=sys.stderr)
    return bool(problems) or not rows


if __name__ == "__main__":
    sys.exit(main())
