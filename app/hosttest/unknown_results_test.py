"""What the text says about the registers behind a call of a function that nobody knows (BLK-82).

A number comes back in a register of its own, or on ARM without the convention for floating-point registers in the
integer ones. What the caller reads behind the call tells which. A compiler never reads what a call has destroyed: the
rest of a register in which only one half is needed, or the upper bytes beside an answer of one byte, are no reading.
The files are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sys
import tempfile

from semantic_differential_test import run

LINKED = ("-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,--unresolved-symbols=ignore-all")
SOFT = {"real": "uint64_t", "single": "uint32_t"}
HARD = {"real": "double", "single": "float"}
PACKED = {**HARD, "pair": "double"}
VECTORS = {**HARD, "vector": "__uint128_t"}
TARGETS = {
    "arm": (("--target=armv7a-linux-androideabi24", "-marm"), SOFT),
    "thumb": (("--target=armv7a-linux-androideabi24", "-mthumb"), SOFT),
    "hard": (("--target=armv7a-linux-gnueabihf", "-mfpu=neon", "-mfloat-abi=hard", "-marm"), PACKED),
    "hard-thumb": (("--target=armv7a-linux-gnueabihf", "-mfpu=neon", "-mfloat-abi=hard", "-mthumb"), PACKED),
    "x86": (("--target=i686-linux-android24",), HARD),
    "x86-64": (("--target=x86_64-linux-android24",), {**PACKED, **VECTORS}),
    "aarch64": (("--target=aarch64-linux-android24",), VECTORS),
    "riscv64": (("--target=riscv64-linux-android35", "-march=rv64gc"), HARD),
}
LEVELS = ("O0", "O1", "O2", "Os")
# The parts of the fixture that a target needs.
PARTS = {"PACKED": lambda name, numbers: "pair" in numbers, "BESIDE": lambda name, numbers: name in ("x86-64", "riscv64"), "VECTORS": lambda name, numbers: "vector" in numbers}
RETURNS_WORD = ("asks_real", "asks_single", "asks_word", "asks_both", "counts_reals", "copies", "hands_word", "checks_word")
# The last number can belong to the result, too: C returns `struct { double value; int found; }` in two registers.
COMPUTED = ("asks_real", "asks_single", "asks_both", "counts_reals", "adds_reals", "finds")
NOTE = "A register the call may overwrite is read afterwards"
MORE = "A call can have more arguments than are shown"
LONGER = "This function can have more parameters than are shown"
WORDS = ("uint32_t", "uint64_t", "uintptr_t")


def unread(text):
    """Variables for numbers that get a value and are never read. A copy to such a variable is no reading."""
    names = set(re.findall(r"\b[jv][0-9a-f]+_(?:q|xmm|f)\d+(?:_\d+)?\b", text))
    readers = {name: set() for name in names}
    for line in text.splitlines():
        found = re.match(r"\s*(?:(\w+) = )?(.*)", line)
        if re.fullmatch(r"\s+(?!return )\w+ \**\w+;", line):
            continue
        for name in re.findall(r"\b\w+\b", found[2]):
            if name in names:
                readers[name].add(found[1] if re.fullmatch(r"\w+;", found[2]) and found[1] in names else "")
    live, more = {name for name in names if "" in readers[name]}, True
    while more:
        more = {name for name in names - live if readers[name] & live}
        live |= more
    return sorted(names - live)


def functions(fixture, parts):
    """The functions of the fixture, and the names of the functions that each of them calls."""
    text = re.sub(r"(?ms)^#ifdef (\w+)\n(.*?)^#endif\n", lambda part: part[2] if part[1] in parts else "", fixture.read_text(encoding="utf-8"))
    return {found[1]: re.findall(r"\b(\w+)_of\(", found[2]) for found in re.finditer(r"(?m)^(?:EXPORTED|static KEPT) .*?(\w+)\([^)]*\) (\{.*(?:\n(?: .*|\}))*)", text)}


def check(tool, clang, fixture, name, level, directory):
    options, numbers = TARGETS[name]
    problems, stem = [], directory / f"{name}-{level}"
    stem.mkdir()
    parts = [part for part, wanted in PARTS.items() if wanted(name, numbers)]
    listed = functions(fixture, parts)
    run(clang, *options, *LINKED, *(f"-D{part}" for part in parts), f"-{level}", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fvisibility=hidden", fixture, "-o", stem / "full.so")
    symbols = {fields[2]: int(fields[0], 16) & (~1 if "thumb" in name else ~0) for fields in map(str.split, run(clang.parent / "llvm-nm", "--defined-only", stem / "full.so").splitlines()) if len(fields) == 3}
    script = stem / "script.txt"
    script.write_text("".join(f"decompile 0x{symbols[function]:x}\n" for function in listed), encoding="utf-8")
    texts = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, stem / "full.so", "--script", script))[1:]
    if len(texts) != len(listed):
        raise RuntimeError(f"{name}-{level}: {len(texts)} texts for {len(listed)} functions")
    headers = {found[2]: found[1] for found in re.finditer(r"(?m)^(\w+) (\w+)\(.*\{$", "".join(texts))}
    for (function, callees), text in zip(listed.items(), texts):
        def fail(what):
            problems.append(f"{name}-{level} {function}: {what}")
        if NOTE in text:
            fail("no compiler reads a register that a call has destroyed")
        if re.search(r"\w+_frm\b", text):
            fail("the text asks how the program rounds")
        # Where a call can have more arguments, a number for them has a line although nobody reads it.
        if function not in COMPUTED and MORE not in text and (left := unread(text)):
            fail(f"nobody reads {left}")
        sites = re.findall(r"\(\((\w[\w ]*)\(\*\)\([^()]*\)\)(?:__\w+Thunk_)?(\w+)_of\w*\)\(", text)
        for result, kind in sites:
            # Nothing can be said about a result that nobody reads, or that is only handed on.
            if kind in ("nothing", "empty", "any", "numbers", "words", "text", "length") or function.startswith("hands_") or result in (WORDS if kind == "word" else (numbers[kind],)):
                continue
            fail(f"the result of {kind}_of is {result}")
        # Eight bytes in two registers are shown where somebody reads both of them.
        if re.search(r"\(uint32_t\)\(\(uint64_t\(\*\)", text):
            fail("nobody wants the upper half of the result")
        if function == "finds" and level != "O0" and not re.search(r"(?m)^\s+\w+" + (" = op_fmul64" if name == "riscv64" else "_xmm0 = "), text):
            fail("the number beside the answer has no line")
        for result, callee in re.findall(r"\(\((\w[\w ]*)\(\*\)\([^()]*\)\)(?:__\w+Thunk_)?(\w+)\)\(", text):
            if result != headers.get(callee, result):
                fail(f"{callee} returns {result}, and its header says {headers.get(callee)}")
        # On x86 no function takes an argument from the register that holds a result.
        if function.startswith("leaves_") and not name.startswith("x86") and not re.search(r"(?m)^\s+\w+ = \(\([\w ]+\(\*\)\([^()]*\)\)(?:__\w+Thunk_)?(?:finds|any)_", text):
            fail("a result that the next call can get has no line")
        if function == "notes" and level != "O0" and name in ("arm", "thumb", "x86") and (LONGER in text or not re.search(r"(?m)^\w+ notes\(float a_\w+\) \{$", text)):
            fail("a function that hands nothing on has one parameter")
        if level != "O0" and re.search(r"= \(\([\w ]+\(\*\)\([^()]*\)\)(?:__\w+Thunk_)?length_of", text):
            fail("a line says that the text needs the length")
        if level != "O0" and any(number not in text for number in {"passes_on": ("3fc00000",), **dict.fromkeys(("gives_two", "gives_behind", "gives_late"), ("40200000", "40600000"))}.get(function, ())):
            fail("a number for a function that can have more parameters is lost")
        if len(sites) != len(callees):
            fail(f"{len(sites)} calls instead of {len(callees)}")
        header = re.search(rf"(?m)^(\w+) {function}\(", text)
        if header is None or (function in RETURNS_WORD and header[1] not in WORDS):
            fail(f"the result is {header and header[1]}")
    return problems, len(listed), sum(map(len, listed.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only", default="", help="a target, or a target and a level as in arm-O2")
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--show", type=int, default=60, help="how many problems to print")
    options = parser.parse_args()
    jobs = [(name, level) for name in TARGETS for level in LEVELS if f"{name}-{level}".startswith(options.only)]
    with tempfile.TemporaryDirectory() as temporary, ThreadPoolExecutor(4) as pool:
        directory = options.keep or Path(temporary)
        results = list(pool.map(lambda job: check(options.tool, options.clang, options.fixture, *job, directory), jobs))
    problems = [problem for found, _, _ in results for problem in found]
    for problem in problems[:options.show]:
        print(problem, file=sys.stderr)
    print(f"unknown results: {len(jobs)} images, {sum(count for _, count, _ in results)} functions, {sum(calls for *_, calls in results)} calls, {len(problems)} problems")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
