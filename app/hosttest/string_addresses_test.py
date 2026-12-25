"""An address put together from constants is shown as the string that starts there (DECOMP-01, BLK-15).

AArch64 loads the page of a string and adds the rest. The page itself is inside some other string here, and that one
must not appear. ARM and Thumb keep the distance to the string in a word behind the code, which the program cannot
change, so its value belongs to the address. The strings of a function are compared with its source for every mode, so
the other ways to build an address are covered as well. The images are only read.

The limits of the rule have functions of their own: a word that the program or the loader can write stays a read, and
so does the word that the loader fills with the address of an import, or on Windows with a check of indirect calls.
A number that is also an address in a table of the loader, such as the names of the symbols, stays a number.
"""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

TOOL, CLANG = sys.argv[1], sys.argv[2]
SHARED = ["-shared", "-fPIC", "-Wl,-Bsymbolic-functions", "-Wl,--unresolved-symbols=ignore-all"]
# The loader corrects the words in the code of these images.
MOVED = ["-shared", "-fno-pic", "-Wl,-Bsymbolic-functions", "-Wl,-z,notext", "-Wl,--unresolved-symbols=ignore-all"]
ARM, THUMB = ["--target=armv7a-linux-androideabi21", "-marm"], ["--target=armv7a-linux-androideabi21", "-mthumb"]
TARGETS = {
    "aarch64": ["--target=aarch64-linux-android28", *SHARED], "aarch64_be": ["--target=aarch64_be-linux-gnu", *SHARED],
    "riscv64": ["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d", *SHARED], "x86_64": ["--target=x86_64-linux-android28", *SHARED],
    "arm": [*ARM, *SHARED], "thumb": [*THUMB, *SHARED], "x86_32": ["--target=i686-linux-android21", *SHARED],
    "arm_moved": [*ARM, "-mno-movt", *MOVED], "thumb_moved": [*THUMB, "-mno-movt", *MOVED],
}
WINDOWS = {"pe32": "i686", "pe64": "x86_64"}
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

static const volatile unsigned fixed_number = 0x12345;
static volatile unsigned changing_number = 0x23456;
static unsigned *const volatile fixed_place = (unsigned *)&changing_number;
extern int outside_number;
unsigned read_fixed(void) { return fixed_number; }
unsigned read_changing(void) { return changing_number; }
void change(void) { changing_number = 7; }
unsigned *read_place(void) { return fixed_place; }
int *read_outside(void) { return &outside_number; }
unsigned start_of_first(void) { return *(const volatile unsigned *)table.first; }

void never(void) { if (fixed_number == 5) sink(table.first); }
void always(void) { if (fixed_number != 5) sink(table.first); }

/* Another image can define this one as well. */
__attribute__((visibility("default"))) int shared_number = 5;
int *read_shared(void) { return &shared_number; }
void nothing(void) {}
static void (*const volatile checks_calls)(void) = nothing;
void *read_check(void) { return (void *)checks_calls; }
"""
EXPECTED = {"show_first": {"first text"}, "give_second": {"second text"}, "give_both": {"first text", "second text"},
            "choose": {"first text", "third text of the table"}, "inside": {"second text"}, "number": set(),
            # Only four bytes are read, and the text says more than the number they make.
            "start_of_first": {"first text"}}


def run(*command):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=120, check=False)
    if result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result.stdout


def windows(target, level, source, folder):
    """The words of `.rdata`: a number and the address of a variable are fixed, the address of a function is not."""
    image, listing = folder / f"{target}-{level}.dll", folder / f"{target}-{level}.map"
    exports = ("read_fixed", "read_changing", "read_place", "read_check", "change")
    run(CLANG, f"--target={WINDOWS[target]}-pc-windows-msvc", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,/noentry", "-Wl,/force:unresolved", "-Wl,/safeseh:no" if target == "pe32" else "-Wl,/dynamicbase",
        *(f"-Wl,/export:{name}" for name in exports), f"-{level}", "-ffreestanding", "-w", source, "-o", image)
    symbols = dict(reversed(line.split()[:2]) for line in run(TOOL, image, "functions").splitlines() if line.startswith("0x"))
    problems = [f"no function {name}" for name in exports if name not in symbols]
    if problems:
        return 0, [f"{target} {level} {problem}" for problem in problems]
    texts = {name: body(run(TOOL, image, "decompile", symbols[name])) for name in exports}
    place = re.search(r"\*\(uint32_t\*\)(0x[0-9a-f]+)", texts["read_changing"])
    wanted = {"read_fixed": "0x12345" in texts["read_fixed"], "read_changing": place is not None and "0x23456" not in texts["read_changing"],
              "read_place": place is not None and f"return {place[1]};" in texts["read_place"],
              "read_check": re.search(r"\*\(uint(32|64)_t\*\)0x", texts["read_check"]) is not None}
    return 0, [f"{target} {level} {name}:\n{texts[name]}" for name, right in wanted.items() if not right]


def reaches_call(text):
    """Whether the only call runs, by the only condition, or None when the condition is no plain number."""
    found = re.search(r"\n( *)if \(0x([01])\) \{\n(.*?)\n\1\}", text, re.S)
    return None if found is None else ("sink" in found[3]) == (found[2] == "1")


def body(text):
    return text[text.index("{"):] if "{" in text else ""


def patched(image, symbols, folder):
    """A word behind the code of ARM is edited: the text follows it, and `undo` brings the old text back."""
    text = run(TOOL, image, "listing", symbols["give_second"])
    word = re.search(r"\[pc(?:, #(0x[0-9a-f]+|\d+))?\]", text)
    at = re.search(r"(?m)^\s*(?:0x)?([0-9a-f]+).*\[pc", text)
    if not word or not at:
        return [f"no word behind the code of give_second\n{text}"]
    ahead = 4 if ".w" in text or "thumb" in image.name else 8
    place = ((int(at[1], 16) + ahead) & ~3) + int(word[1] or "0", 0)
    data = image.read_bytes()
    # The code and the constants are in one segment, whose place in the file follows from the program headers.
    offset = next(start + place - address for start, address, size in segments(data) if address <= place < address + size)
    old = int.from_bytes(data[offset:offset + 4], "little")
    distance = len("first text\0\0")  # `first` is one array of twelve bytes in front of `second`.
    script = folder / f"{image.name}.txt"
    patch = lambda value: f"edit 0x{place:x} patch " + " ".join(f"{byte:02x}" for byte in value.to_bytes(4, "little"))
    show = f"decompile {symbols['give_second']}"
    script.write_text("\n".join([show, patch(old - distance), show, "undo", show]) + "\n", encoding="utf-8")
    shown = re.findall(r'return "([^"]*)"', run(TOOL, image, "--project", folder / f"{image.name}.mint", "--script", script))
    return [] if shown == ["second text", "first text", "second text"] else [f"an edited word: {shown}"]


def segments(data):
    start, size, count = int.from_bytes(data[28:32], "little"), int.from_bytes(data[42:44], "little"), int.from_bytes(data[44:46], "little")
    for at in range(start, start + size * count, size):
        kind, offset, address, _, length = (int.from_bytes(data[at + n:at + n + 4], "little") for n in range(0, 20, 4))
        if kind == 1:
            yield offset, address, length


def check(target, level, source, folder):
    problems, shown = [], 0
    image = folder / f"{target}-{level}.so"
    run(CLANG, *TARGETS[target], f"-{level}", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-w", source, "-o", image)
    symbols = dict(reversed(line.split()[:2]) for line in run(TOOL, image, "functions").splitlines() if line.startswith("0x"))
    texts = {}
    for name in [*EXPECTED, "read_fixed", "read_changing", "read_place", "read_outside", "read_shared", "never", "always"]:
        if name not in symbols:
            problems.append(f"no function {name}")
            continue
        texts[name] = run(TOOL, image, "decompile", symbols[name])
    for name, expected in EXPECTED.items():
        # The code itself adds a chosen distance to the page, or it takes the base of its data from a stack slot.
        if name not in texts or (name, target) == ("choose", "riscv64") or (name, target, level) == ("inside", "x86_32", "O0"):
            continue
        found = set(re.findall(r'"([^"]*)"', body(texts[name])))
        shown += len(found & expected)
        if found != expected:
            problems.append(f"{name}: expected {sorted(expected)}\n{texts[name]}")
    for name, reached in (("never", False), ("always", True)):
        if name in texts and reaches_call(body(texts[name])) != reached:
            problems.append(f"{name}: a condition that a fixed number decides\n{texts[name]}")
    # A number is shown where nothing can change it, and nowhere else.
    for name, number, constant in (("read_fixed", "0x12345", True), ("read_changing", "0x23456", False)):
        if name in texts and (number in body(texts[name])) != constant:
            problems.append(f"{name}: {number} must {'' if constant else 'not '}be there\n{texts[name]}")
    reads = {name: set(re.findall(r"\*\(u?int(?:32|64)_t\*\)(0x[0-9a-f]+)", body(text))) for name, text in texts.items()}
    for name in ("read_place", "read_outside", "read_shared", "read_changing"):
        # The pointer is in memory that cannot be written here, and the loader puts the address of the variable there.
        if name == "read_place" and target.endswith("_moved"):
            if name in texts and not any(f"return {address};" in texts[name] for address in reads.get("read_changing", ())):
                problems.append(f"{name}: the address of the variable must be there\n{texts[name]}")
        elif name in texts and not reads[name]:
            problems.append(f"{name}: the read of a word that the loader or the program writes is gone\n{texts[name]}")
    if target in ("arm", "thumb") and level == "O2" and not problems:
        problems += patched(image, symbols, folder)
    return shown, [f"{target} {level} {problem}" for problem in problems]


def tables(target, folder):
    """Numbers that are also addresses in the names of the symbols, which only the loader reads."""
    source, image, bare = folder / f"{target}-tables.c", folder / f"{target}-tables.so", folder / f"{target}-bare.so"
    names = [f"a_name_that_only_the_loader_reads_{n:02d}" for n in range(24)]
    numbers = range(0x180, 0x1000, 0x20)
    source.write_text("".join(f"void {name}(void) {{}}\n" for name in names) + "void numbers(volatile __SIZE_TYPE__ *out) {" +
                      "".join(f" out[{n}] = {number:#x};" for n, number in enumerate(numbers)) + " }\n", encoding="utf-8")
    run(CLANG, *TARGETS[target], "-O1", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-w", source, "-o", image)
    # Without section headers the loader itself still knows where the names are.
    run(Path(CLANG).parent / "llvm-objcopy", "--strip-sections", image, bare)
    problems, data = [], image.read_bytes()
    first, last = data.find(names[0].encode()), data.find(names[-1].encode())
    if not numbers[0] <= first < last < numbers[-1]:
        problems.append(f"the names are at {first:#x} to {last:#x}")
    for file in (image, bare):
        symbols = dict(reversed(line.split()[:2]) for line in run(TOOL, file, "functions").splitlines() if line.startswith("0x"))
        text = body(run(TOOL, file, "decompile", symbols["numbers"]))
        missing = [number for number in numbers if f"{number:#x}" not in text]
        if '"' in text or missing:
            problems.append(f"{file.name}: {len(missing)} numbers are missing\n{text}")
    return 0, [f"{target} tables: {problem}" for problem in problems]


def main():
    rows = [FILLER % n for n in range(64)]
    with tempfile.TemporaryDirectory(prefix="mint-strings-") as temporary:
        folder = Path(temporary)
        source = folder / "strings.c"
        source.write_text(SOURCE % (len(rows[0]) + 1, ", ".join(f'"{row}"' for row in rows)), encoding="utf-8")
        with ThreadPoolExecutor(4) as pool:
            jobs = [pool.submit(check if target in TARGETS else windows, target, level, source, folder)
                    for target in (*TARGETS, *WINDOWS) for level in ("O0", "O1", "O2", "Os")]
            jobs += [pool.submit(tables, target, folder) for target in ("aarch64", "x86_64", "arm", "thumb", "x86_32")]
            results = [job.result() for job in jobs]
    problems = [problem for _, found in results for problem in found]
    print(f"{sum(shown for shown, _ in results)} strings shown in {len(results)} images, {len(problems)} problems")
    for problem in problems[:6]:
        print(f"string addresses: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
