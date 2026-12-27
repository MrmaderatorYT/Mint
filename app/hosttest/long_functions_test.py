#!/usr/bin/env python3
"""Checks that a function which is four times as long does not take far more than four times the work.

Each step that looks at the whole function again for every call, test or exit of it makes the time grow with the square of
the length. Real programs have functions with thousands of calls, for example to register things, and a tablet is slow.
The same holds for the number of functions in a file."""

import argparse
import re
import resource
import subprocess
import sys
import tempfile
from pathlib import Path

TARGETS = {"aarch64": "aarch64-linux-android28", "x86_64": "x86_64-linux-android28", "x86_32": "i686-linux-android28"}
HEAD = "typedef unsigned long word;\ntypedef unsigned long long wide;\n"


def calls(count):
    return HEAD + "word h(word, word);\nword f(word a) {\n" + "".join(f"  a = h(a, {n});\n" for n in range(count)) + "  return a;\n}\n"


def arguments(count):
    return HEAD + "void h(word, word, word, word, word, word, word, word);\nvoid f(word a, word b) {\n" + "".join(
        f"  h(a, {n}, b, a, 5, 6, a + {n}, b);\n" for n in range(count)) + "}\n"


def tests(count):
    return HEAD + "void h(word);\nvoid f(word a) {\n" + "".join(f"  if (a & {1 << n % 30}) h({n});\n" for n in range(count)) + "}\n"


def exits(count):
    return HEAD + "word h(word);\nword f(word a) {\n" + "".join(f"  if (h({n}) == a) return a * {n + 3};\n" for n in range(count)) + "  return 0;\n}\n"


def loops(count):
    return HEAD + "word f(word *p, word n) {\n  word s = 0;\n" + "".join(
        f"  for (word k = 0; k < n; ++k) s = s * {2 * n + 3} + p[k];\n" for n in range(count)) + "  return s;\n}\n"


def pointers(count):
    return HEAD + "word f(word (**t)(word, word), word a) {\n" + "".join(f"  a = t[{n}](a, {n});\n" for n in range(count)) + "  return a;\n}\n"


def products(count):
    return HEAD + "wide h(wide, wide);\nwide f(wide a, wide b) {\n" + "".join(f"  a = h(a * b + {n}, b ^ {n * 77}ull << 21);\n" for n in range(count)) + "  return a;\n}\n"


def functions(count):
    return HEAD + "".join(f"word f{n}(word a, word b) {{ return (a ^ {n + 1}) * b + {n}; }}\n" for n in range(count))


# The smaller length of each. Without a command for `f` only the file is opened.
SAMPLES = [("aarch64", calls, 2500), ("x86_32", calls, 1000), ("x86_32", arguments, 1000), ("aarch64", tests, 1000), ("x86_64", exits, 750),
           ("aarch64", loops, 500), ("x86_32", pointers, 1500), ("x86_32", products, 300), ("aarch64", functions, 10000)]
LONGER = 4
MOST = 6  # Times the work. The square would be 16.
SPARE = 0.3  # Seconds for what does not depend on the length.
TRIES = 8  # Cores are not equally fast, and other programs take them away.


def spent(command):
    """The text, and the processor time of the command."""
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=600)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return done, after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool")
    parser.add_argument("clang")
    parser.add_argument("--only", default="")
    options = parser.parse_args()
    problems = 0
    with tempfile.TemporaryDirectory() as folder:
        for target, sample, count in SAMPLES:
            name = f"{target} {sample.__name__}"
            if options.only not in name:
                continue
            commands = []
            for length in (count, LONGER * count):
                source, image = Path(folder, f"{sample.__name__}-{length}.c"), Path(folder, f"{sample.__name__}-{length}-{target}.so")
                source.write_text(sample(length))
                subprocess.run([options.clang, f"--target={TARGETS[target]}", "-O1", "-w", "-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,-Bsymbolic", source, "-o", image], check=True)
                listed = subprocess.run([options.tool, image, "functions"], capture_output=True, text=True, check=True).stdout
                entry = re.search(r"^(0x[0-9a-f]+)\tf\t", listed, re.M)
                commands.append([options.tool, image, *(["decompile", entry[1]] if entry else ["summary"])])
            best = [float("inf"), float("inf")]
            for _ in range(TRIES):
                for n, command in enumerate(commands):
                    done, seconds = spent(command)
                    best[n] = min(best[n], seconds)
                    if done.returncode not in (0, 1) or (command[2] == "decompile" and "Decompilation status: " not in done.stdout):
                        sys.exit(f"{name}: exit {done.returncode}\n{done.stderr[-400:]}")
                if best[1] <= MOST * best[0] + SPARE:
                    break
            else:
                problems += 1
                print(f"{name}: {best[1] / best[0]:.1f} times the work for {LONGER} times the length")
            print(f"{name}: {count} in {best[0]:.2f} s, {LONGER * count} in {best[1]:.2f} s")
    print(f"{problems} problems")
    return problems != 0


if __name__ == "__main__":
    sys.exit(main())
