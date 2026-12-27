"""Helpers of compilers that make room on the stack of their caller, on 32-bit Windows (BLK-54).

A function with a large frame calls `__chkstk`, and `alloca` does the same. The callee lowers the stack pointer of its
caller by the number in eax. Most files do not name it, so Mint has to see that from its code, and from the name when it
is imported. The recovered functions run next to the source of the fixture. Those written in assembler return the place of
their room. The images themselves are only read.

Functions that align their stack pointer as GCC does keep the address of their first argument to find the old one again.
That says nothing about the number of their arguments, as long as nobody else gets the address.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sys
import tempfile

from semantic_differential_test import run
from x86_instructions_test import LOW, native_command

SUPPORT = Path(__file__).resolve().parents[2] / "docs" / "user"
ALIGNED = ["aligned", "aligned_saving"]
COMPILED = ["large", "by_size", "large_and_by_size", "sometimes", *ALIGNED]
MORE = "This function can have more parameters than are shown."
# How each helper rounds the new stack pointer. None: it does not lower it, and the caller does that.
HELPERS = {"_chkstk": 1, "_alloca_probe_16": 16, "_alloca_probe_8": 8, "copies": 1, "touches": None, "own_frame": None}
LIBRARY = ["_chkstk", "_alloca_probe_16", "_alloca_probe_8"]
VALUES = [(0, 0), (1, 2), (3, 0xffffffff), (0x12345678, 9), (0xfffffff5, 0x7fffffff), (4095, 127), (77, 0x80000101)]
SIZES = [4, 8, 20, 100, 4095, 4096, 4097, 9000]
TOP = 0x50000000 + 0x200000
JOBS = [(level, imported) for level in ("O0", "O1", "O2", "Os") for imported in (False, True)]


def build(clang, fixture, level, imported, directory):
    image, extra = directory / "image.dll", []
    if imported:
        definition, library = directory / "ntdll.def", directory / "ntdll.lib"
        definition.write_text("LIBRARY ntdll.dll\nEXPORTS\n" + "".join(f" {name}\n" for name in LIBRARY), encoding="utf-8")
        run(clang.parent / "llvm-dlltool", "-m", "i386", "-d", definition, "-l", library)
        extra = ["-DIMPORTED", library]
    exports = [f"-Wl,/export:{name}" for name in [*(f"uses_{helper}" for helper in HELPERS), *ALIGNED, "aligned_giving"]]
    # Vector code would read constants of the image, and nobody maps that.
    run(clang, "--target=i686-pc-windows-msvc", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,/noentry", *exports, f"-{level}", "-ffreestanding", "-fno-builtin",
        "-fno-stack-protector", "-fno-vectorize", "-w", fixture, *extra, "-o", image)
    return image


def program(texts, helpers):
    """C that runs the recovered functions, each on a stack of its own below 4 GiB."""
    units, rows = [], []
    for index, (name, text) in enumerate(texts.items()):
        top = TOP - 0x8000 * index
        text = re.sub(r"(?m)^    uint32_t in_esp;$", f"    uint32_t in_esp = {top:#x};", text)
        text = re.sub(r"(?m)^    uint32_t (in_e\w\w);$", r"    uint32_t \1 = 0x5a5a;", text)
        for other in texts:
            text = re.sub(rf"\b{other}\b(?! *=)", f"text_{other}", text)
        units.append(text)
        values = ", ".join(f"{size}u" for size in SIZES) if name.startswith("uses_") else ", ".join(f"{a}u, {b}u" for a, b in VALUES)
        step, call = (1, f"text_{name}(v[n]) - {top:#x}") if name.startswith("uses_") else (2, f"text_{name}(v[n], v[n + 1])")
        if name != "fill":
            rows.append(f'  {{ static const uint32_t v[] = {{{values}}}; for (unsigned n = 0; n < sizeof v / sizeof *v; n += {step}) printf("{name} %x\\n", (unsigned)({call})); }}\n')
    # What a helper does to the stack stands in the text of the caller. Two of them give the size back.
    stubs = "".join(f"static uint32_t {name}(uint32_t size) {{ return size; }}\n" for name in sorted(helpers))
    prototypes = "".join(re.search(rf"(?m)^(\w+ text_{name}\([^)]*\)) \{{$", unit).group(1) + ";\n" for name, unit in zip(texts, units))
    return ("#include <stdint.h>\n#include <stdio.h>\n#include <sys/mman.h>\n#include \"mint_pseudo_c.h\"\n" + stubs + prototypes + "\n".join(units) +
            "int main(void) {\n  setvbuf(stdout, 0, _IONBF, 0);\n  if (mmap((void *)0x50000000, 0x210000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) != (void *)0x50000000) { perror(\"mmap\"); return 1; }\n" +
            "".join(rows) + "  return 0;\n}\n")


def expected(compiler, fixture, directory):
    source = directory / "source.c"
    rows = "".join(f'  for (unsigned n = 0; n < sizeof v / sizeof *v; n += 2) printf("{name} %x\\n", {name}(v[n], v[n + 1]));\n' for name in COMPILED)
    source.write_text(f'#define HOST 1\n#include <stdio.h>\n#include "{fixture}"\nint main(void) {{\n'
                      f"  static const unsigned v[] = {{{', '.join(f'{a}u, {b}u' for a, b in VALUES)}}};\n{rows}  return 0;\n}}\n", encoding="utf-8")
    run(compiler, "-O1", "-w", source, "-o", source.with_suffix(""))
    lines = run(source.with_suffix("")).splitlines()
    for name, multiple in HELPERS.items():
        # The caller has saved ebp, and its room lies below that.
        places = [((TOP - 4 - size) // (multiple or 1) * (multiple or 1) - TOP) & 0xffffffff for size in SIZES]
        lines += [f"uses_{name} {place:x}" for place in places]
    return {name: [line for line in lines if line.split()[0] == name] for name in COMPILED + [f"uses_{name}" for name in HELPERS]}


def check(arguments, native, results, level, imported, directory):
    label = f"{level}{' with imported helpers' if imported else ''}"
    directory = directory / f"{level}{'-imported' if imported else ''}"
    directory.mkdir()
    image = build(arguments.clang, arguments.fixture, level, imported, directory)
    listed = {}
    for line in run(arguments.tool, image, "functions").splitlines():
        if line.startswith("0x"):
            address, name = line.split("\t")[:2]
            listed[name] = address
    wanted = ["fill", *results]
    missing = [name for name in [*wanted, "aligned_giving"] if name not in listed]
    if missing:
        return label, 0, [f"{', '.join(missing)}: not found"]
    texts = {name: run(arguments.tool, image, "decompile", listed[name]) for name in wanted}
    problems = [f"{name}: the number of its parameters\n{texts[name][:3000]}" for name in ALIGNED
                if MORE in texts[name] or f"uint32_t {name}(uint32_t a_stack0, uint32_t a_stack1) {{" not in texts[name]]
    # The address in the new frame only finds the old stack pointer again, so nobody else can change the arguments.
    problems += [f"{name}: its parameters are read from memory\n{texts[name][:3000]}" for name in ALIGNED if "mint_stack_p4" in texts[name]]
    if MORE not in run(arguments.tool, image, "decompile", listed["aligned_giving"]):
        problems.append("aligned_giving: the address of its arguments goes away, and the text does not say so")
    if not native:
        return label, 0, problems
    called = {callee for text in texts.values() for callee in re.findall(r"\(\(\w+\(\*\)\([^()]*\)\)(\w+)\)\(", text)}
    source = directory / "text.c"
    source.write_text(program(texts, called - set(texts)), encoding="utf-8")
    try:
        run(*native, "-O1", "-w", "-fwrapv", "-fno-strict-aliasing", "-fsigned-char", *LOW, "-I", SUPPORT, source, "-o", source.with_suffix(""))
        lines = run(source.with_suffix("")).splitlines()
    except RuntimeError as error:
        return label, 0, [*problems, f"the recovered text: {error}"]
    for name, rows in results.items():
        mine = [line for line in lines if line.split()[0] == name]
        if mine != rows:
            wrong = next((f"{a!r}, expected {b!r}" for a, b in zip(mine, rows) if a != b), "missing results")
            problems.append(f"{name}: {wrong}\n{texts[name][:3000]}")
    return label, len(results), problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("compiler")
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only")
    parser.add_argument("--keep", type=Path)
    arguments = parser.parse_args()
    arguments.tool, arguments.fixture = arguments.tool.resolve(), arguments.fixture.resolve()
    native = native_command(arguments.compiler)
    with tempfile.TemporaryDirectory(prefix="mint-room-") as temporary, ThreadPoolExecutor(4) as pool:
        directory = arguments.keep or Path(temporary)
        results = expected(arguments.compiler, arguments.fixture, directory)
        jobs = [job for job in JOBS if arguments.only in (None, job[0])]
        found = list(pool.map(lambda job: check(arguments, native, results, *job, directory), jobs))
    problems = [f"{label}: {problem}" for label, _, messages in found for problem in messages]
    for problem in problems[:20]:
        print(f"stack room: {problem}", file=sys.stderr)
    print(f"{len(found)} images, {sum(count for _, count, _ in found)} functions run, {len(problems)} problems{'' if native else '; nothing was executed'}")
    return bool(problems) or not found


if __name__ == "__main__":
    sys.exit(main())
