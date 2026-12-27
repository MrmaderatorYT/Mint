"""Recovers jump tables from every supported target and checks each case label by execution (CFG-02).

The analyzed images are only read. What runs natively is the host build of fixtures/switch_idioms.c, which gives
the expected results; the interpreter runs the lifted code of each image with the same arguments.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parent / "fixtures" / "switch_idioms.c"
SHARED = ["-shared", "-fPIC"]
STATIC = ["-fno-pic", "-static", "-Wl,-e,dense"]
WINDOWS = ["-shared", "-Wl,/noentry", "-Wl,/nodefaultlib"]
MACHO = ["-dynamiclib", "-nostdlib", "-Wl,-undefined,dynamic_lookup"]
TARGETS = {
    "aarch64": ["--target=aarch64-linux-gnu", *SHARED], "aarch64_be": ["--target=aarch64_be-linux-gnu", *SHARED],
    "x86_64": ["--target=x86_64-linux-gnu", *SHARED], "x86_64-static": ["--target=x86_64-linux-gnu", *STATIC],
    "x86_32": ["--target=i686-linux-gnu", *SHARED], "x86_32-frameless": ["--target=i686-linux-gnu", "-fomit-frame-pointer", *SHARED], "x86_32-static": ["--target=i686-linux-gnu", *STATIC],
    "arm": ["--target=armv7a-linux-gnueabi", "-mcpu=cortex-a15", "-marm", *SHARED], "thumb": ["--target=armv7a-linux-gnueabi", "-mthumb", *SHARED],
    "riscv64": ["--target=riscv64-unknown-elf", "-march=rv64gc", *SHARED], "riscv32": ["--target=riscv32-unknown-elf", "-march=rv32gc", *SHARED],
    "windows64": ["--target=x86_64-pc-windows-msvc", *WINDOWS], "windows32": ["--target=i686-pc-windows-msvc", *WINDOWS],
}
WORD32 = ("x86_32", "arm", "thumb", "riscv32", "windows32")


def first(count, bias=0):
    """Selectors around a table of `count` entries, with the index each of them has."""
    return count, [(n + bias, n if 0 <= n < count else -1) for n in range(-3, count + 4)]


# Function -> number of entries and (selector, index) pairs.
FUNCTIONS = {
    "dense": first(16), "shifted": first(16, 100), "negative": first(16, -4), "large": first(64), "duplicates": first(16), "holes": first(20),
    "fall_through": first(16), "guarded_twice": first(16), "wide": (16, [(n, n if n < 16 else -1) for n in range(20)] + [(1 << 32, -1), (1 << 40 | 3, -1)]),
    # Bits the source ignores must not reach the index.
    "narrow8": (16, [((n + 32) & 0xff | 0x7300, n if n < 16 else -1) for n in range(20)]), "narrow16": (16, [((n + 1000) | 0x50000, n if n < 16 else -1) for n in range(20)]),
    "masked": (16, [(n | 0x340, n) for n in range(16)]), "top_bits": (16, [((n << 28) - (1 << 32 if n > 7 else 0) | 0x5a5, n) for n in range(16)]),
    # p[i] is (selector + 3 * i) & 31.
    "in_memory": (16, [(n, (n + 6) & 31 if (n + 6) & 31 < 16 else -1) for n in range(32)]), "in_loop": (16, [(n, n if n < 16 else -1) for n in range(32)]),
    "two_tables": (16, [(n, -1) for n in range(32)]), "unreachable_default": (16, [(n, n) for n in range(16)]),
    "unreachable_gaps": (13, [(n, n) for n in (0, 2, 3, 6, 7, 9, 10, 12, 14, 15, 17, 18, 19)]),
    "through_thunk": first(4), "two_level": (10, first(10)[1]),
    # The upper half of the register of a 32-bit parameter holds anything.
    **{name: (4, [(n | 0x5a << 32, n if n < 4 else -1) for n in range(8)]) for name in ("extended_byte", "extended_half", "extended_word")},
    # The first byte of program n is n.
    "threaded": (5, [(n, n) for n in range(4)]), "threaded_with_test": (5, [(n, n) for n in range(4)]), "threaded_by_byte": (256, [(n, n) for n in range(4)]),
    "two_label_tables": (6, [(n, -1) for n in range(16)]), "through_handlers": (3, [(n, -1) for n in range(8)]),
    "behind_call": first(16), "behind_shown": first(16), "behind_taken": first(16),
    "behind_fast": (16, [(n, index if (index := (n & 3) * 5 + 1) < 16 else -1) for n in range(8)]),
}
ARM64 = ("aarch64", "aarch64_be")
ONLY = {"through_thunk": ("x86_32",), "two_level": ("x86_32-static",), "extended_byte": ARM64, "extended_half": ARM64, "extended_word": ARM64}


def unproved(target, level):
    """The functions that stay open, with the labels that are shown all the same and how: by index or by address."""
    # The compiler leaves out the frame, and PE does not say where such a function ends. Its jumps can be calls.
    unknown = target.startswith("windows") and level != "O0"
    # That is so for a table of addresses. The distances of windows64 lead to labels.
    listed = not unknown or target == "windows64"
    every = (16, "indexed") if listed else (0, "by address")
    # Without optimization the entries that no value uses lead to a block of their own.
    some = ((14, "by address") if level == "O0" else (13, "indexed")) if listed else (0, "by address")
    # Without a range test there is no proof. A 64-bit selector is tested by a subtraction chain on 32-bit targets.
    left = {"unreachable_default": every, "unreachable_gaps": some, "two_label_tables": (0 if unknown else 6, "by address"),
            "threaded": (5, "indexed")}
    if target.split("-")[0] in WORD32:
        left["wide"] = every
    if target == "windows64" and unknown:
        # Only the first index is known to be small: it comes from the first byte of four programs.
        left["threaded"] = left["threaded_by_byte"] = (4, "by address")
    if level == "O0":
        # There is one jump, and every place that leads to it has its own index.
        left.update(threaded=(5, "by address"), threaded_with_test=(5, "by address"), threaded_by_byte=(6, "by address"))
    return left


def run(*command):
    return subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=240, check=False)


def expectations(host, directory):
    """The value of every probe according to the host build of the source."""
    program = Path(directory) / "host.c"
    calls = []
    for name, (count, pairs) in FUNCTIONS.items():
        for selector, index in pairs:
            for value in (-1234567, 97):
                calls.append(f'    fill({selector}LL); printf("{name} %lld %d %d {index} {count}\\n", {selector}LL, {value}, {name}({selector}LL, {value}, p));\n')
    program.write_text(f'#define HOST 1\n#include <stdio.h>\n#include "{SOURCE}"\nstatic int p[8];\n'
                       "static void fill(long long n) { for (int i = 0; i < 8; ++i) p[i] = (int)((n + i * 3) & 31); }\n"
                       "int main(void) {\n" + "".join(calls) + "}\n", encoding="utf-8")
    built = run(host, "-O0", "-fwrapv", "-w", program, "-o", program.with_suffix(""))
    if built.returncode:
        raise SystemExit(built.stderr[-2000:])
    return run(program.with_suffix("")).stdout.splitlines()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool"); parser.add_argument("clang"); parser.add_argument("--host-compiler", default="cc")
    parser.add_argument("--only"); parser.add_argument("--keep")
    arguments = parser.parse_args()
    failures = 0
    with tempfile.TemporaryDirectory(prefix="mint-switch-") as directory, ThreadPoolExecutor(4) as pool:
        directory = arguments.keep or directory
        rows = expectations(arguments.host_compiler, directory)

        def one(job):
            target, level = job
            chosen = [name for name in FUNCTIONS if target in ONLY.get(name, (target,))]
            stem = Path(directory) / f"{target}-{level}"
            exports = [f"-Wl,/export:{name}" for name in chosen] if target.startswith("windows") else []
            table = stem.with_suffix(".txt")
            table.write_text("\n".join(row for row in rows if row.split(" ", 1)[0] in chosen) + "\n", encoding="utf-8")
            built = run(arguments.clang, *TARGETS[target], *exports, f"-{level}", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-fwrapv", "-w",
                        "-fno-stack-protector", SOURCE, "-o", stem.with_suffix(".bin"))
            if built.returncode:
                return target, level, chosen, [f"wrong\tcompiler\t{built.stderr[-800:]}"]
            ran = run(arguments.tool, stem.with_suffix(".bin"), table)
            return target, level, chosen, ran.stdout.splitlines() or [f"wrong\ttool\t{ran.stderr[-400:]}"]

        jobs = [(target, level) for target in TARGETS for level in ("O0", "O1", "O2", "Os") if not arguments.only or target.startswith(arguments.only)]
        for target, level, chosen, lines in pool.map(one, jobs):
            rows_ = [line.split("\t") for line in lines]
            left = {row[1]: (int(row[3]), row[4]) for row in rows_ if row[0] == "open"}
            expected = unproved(target, level)
            passed = next((row[1:] for row in rows_ if row[0] == "passed"), ["0", "0", "0"])
            print(f"{target:14} {level}: {len(chosen) - len(left)} of {len(chosen)} functions proved, {passed[1]} labels entered, {passed[0]} runs agree")
            wrong = [" ".join(row[1:]) for row in rows_ if row[0] == "wrong"]
            # The jump through a table of functions is a call that ends the function. Elsewhere it already is one in the code.
            calls = ["through_handlers"] if level != "O0" and target.split("-")[0] not in ("x86_32", "windows32") else []
            if (shown := [row[1] for row in rows_ if row[0] == "call"]) != calls:
                wrong.append(f"calls at the end are {shown}, expected {calls}")
            wrong += [f"{name} is {left.get(name, 'proved')}, expected {expected.get(name, 'a proof')}"
                      for name in sorted(set(left) | set(expected)) if left.get(name) != expected.get(name)]
            wrong += [f"{row[1]} shows an unproved table as proved" for row in rows_ if row[0] == "open" and row[2] != "partial"]
            wrong += [f"{row[1]}: {row[5]} runs end at a jump that names every label" for row in rows_
                      if row[0] == "open" and row[5] != "0" and int(row[3]) > 4]
            for problem in wrong:
                print(f"switch matrix: {target} {level}: {problem}", file=sys.stderr)
            failures += len(wrong)
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
