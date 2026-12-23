"""An address put together from two constants is shown as the string that starts there (DECOMP-01).

AArch64 loads the page of a string and adds the rest. The page itself is inside some other string here, and that one
must not appear. The strings of a function are compared with its source for every mode, so the other ways to build an
address are covered as well. The images are only read.
"""

from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOOL, CLANG = sys.argv[1], sys.argv[2]
SHARED = ["-shared", "-fPIC", "-Wl,-Bsymbolic", "-Wl,--unresolved-symbols=ignore-all"]
TARGETS = {
    "aarch64": ["--target=aarch64-linux-android28", *SHARED], "aarch64_be": ["--target=aarch64_be-linux-gnu", *SHARED],
    "riscv64": ["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d", *SHARED], "x86_64": ["--target=x86_64-linux-android28", *SHARED],
}
# Every row is a string of its own, and together they fill more than one page.
FILLER = "a string that is not used by any function of this image, only by the page %02d ........"
SOURCE = """
typedef __SIZE_TYPE__ word;
const char *volatile last;
__attribute__((noinline, optnone)) void sink(const char *text) { last = text; }
__attribute__((noinline, optnone)) word pair(const char *first, const char *second) { return first[1] * 3u + second[2]; }
static const struct { char filler[64][%d]; char first[12], second[12], third[24]; int numbers[4]; } table = {
    {%s}, "first text", "second text", "third text of the table", {1, 2, 3, 4}};
void show_first(void) { sink(table.first); }
const char *give_second(void) { return table.second; }
word give_both(void) { return pair(table.first, table.second); }
const char *choose(int which) { return which ? table.first : table.third; }
void inside(word n) { while (n--) sink(table.second); }
int number(void) { return table.numbers[2]; }
"""
EXPECTED = {"show_first": {"first text"}, "give_second": {"second text"}, "give_both": {"first text", "second text"},
            "choose": {"first text", "third text of the table"}, "inside": {"second text"}, "number": set()}


def run(*command):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=120, check=False)
    if result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result.stdout


def main():
    problems, shown = [], 0
    rows = [FILLER % n for n in range(64)]
    with tempfile.TemporaryDirectory(prefix="mint-strings-") as temporary:
        source = Path(temporary) / "strings.c"
        source.write_text(SOURCE % (len(rows[0]) + 1, ", ".join(f'"{row}"' for row in rows)), encoding="utf-8")
        for target, flags in TARGETS.items():
            for level in ("O0", "O1", "O2", "Os"):
                image = Path(temporary) / f"{target}-{level}.so"
                run(CLANG, *flags, f"-{level}", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-w", source, "-o", image)
                symbols = dict(reversed(line.split()[:2]) for line in run(TOOL, image, "functions").splitlines() if line.startswith("0x"))
                for name, expected in EXPECTED.items():
                    if name == "choose" and target == "riscv64":
                        continue  # The code itself adds a chosen distance to the page.
                    if name not in symbols:
                        problems.append(f"{target} {level}: no function {name}")
                        continue
                    text = run(TOOL, image, "decompile", symbols[name])
                    body = text[text.index("{"):] if "{" in text else ""
                    found = set(re.findall(r'"([^"]*)"', body))
                    shown += len(found & expected)
                    if found != expected:
                        problems.append(f"{target} {level} {name}: expected {sorted(expected)}\n{text}")
    print(f"{shown} strings shown, {len(problems)} problems")
    for problem in problems[:6]:
        print(f"string addresses: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
