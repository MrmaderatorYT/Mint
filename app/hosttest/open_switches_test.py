"""Reads the cases of `switch` statements whose tables of distances lie in the data and have no limit (BLK-44).

The source names every value of the index, so the compiler does not test it. Each of these values has to be shown and
no other one, as a list that nothing proves. A saved project has to give the same text. The recovered functions run next
to the source of the fixture for all of the values, and both have to give the same results. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from format_calls_test import linker, PLACED, SUPPORT
from semantic_differential_test import mapped_image, run
from x86_instructions_test import native_command

LEVELS = ("O0", "O1", "O2", "Os")
ELF = ["-nostdlib", "-fuse-ld=lld", "-Wl,-Bsymbolic"]
WINDOWS = ["-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,/noentry", "-mno-stack-arg-probe", "-Wl,/base:0x30000000"]
TARGETS = {
    "aarch64": ["--target=aarch64-linux-android28", *ELF], "aarch64_wide": ["--target=aarch64-linux-android28", "-DWIDE", *ELF],
    "aarch64_be": ["--target=aarch64_be-linux-gnu", *ELF], "x86_64": ["--target=x86_64-linux-android28", *ELF],
    "x86_32": ["--target=i686-linux-android28", *ELF],
    "riscv64": ["--target=riscv64-linux-android35", *ELF], "riscv32": ["--target=riscv32-linux-gnu", "-march=rv32gc", "-mabi=ilp32d", *ELF],
    "pe64": ["--target=x86_64-pc-windows-msvc", *WINDOWS], "pe64_arm": ["--target=aarch64-pc-windows-msvc", *WINDOWS],
    "macho_x86_64": ["--target=x86_64-apple-macos12"], "macho_arm64": ["--target=arm64-apple-macos12"],
}
ELF_TARGETS = [target for target, options in TARGETS.items() if options[-1] == ELF[-1]]
PLACE = "-Wl,--image-base=0x30000000"
# The addresses of the second form start at 0, as in most libraries, so numbers in the code are the same as some in the
# tables. In the last form only calls say where a function starts, and nothing says where it ends.
FORMS = {"shared": ["-shared", "-fPIC", PLACE], "stripped": ["-shared", "-fPIC", "-s"],
         "static": ["-static", "-fPIE", "-DSTATIC", PLACE, "-Wl,-e,_start", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-s"]}
GAPS = (0, 1, 3, 4, 5, 7, 8, 9, 10, 12, 13, 14, 15, 17, 18)
# The values of each switch, from 0 on as the table counts them.
CASES = {"front": [range(14)], "many": [range(32)], "behind": [range(15)], "gaps": [GAPS], "from_five": [range(14)], "twice": [range(14), range(13)], "far_apart": [range(14)]}
# The calls for one value. The recovered function has the same parameters, each as wide as a register: W() is the word in it.
CALLS = {name: "{0}(W(kind), W(x))" for name in CASES} | {
    "from_five": "{0}(W(x), &bytes[kind + 5])", "twice": "{0}(W(12), W(x), W(kind + 10)) + {0}(W(kind), W(x), W(11))", "far_apart": "{0}(W(kind), W(x), values)"}
VALUES = (0, 1, 0x12345678, 0x80000001, 0xffffffff)
OPEN = "Unresolved indirect transfer: nothing proves that the jump has no other target"

HOST = """#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#define EXPORT static
#define W(value) %s(value)
#include "%s"
#include "mint_pseudo_c.h"
static void op_trap(void) { abort(); }
static const uint32_t values[8] = {3, 1, 4, 1, 5, 9, 2, 6};
static unsigned char bytes[32];
%s
%s
int main(void) {
    static const uint32_t inputs[] = {%s};
    for (unsigned n = 0; n < 32; ++n) bytes[n] = (unsigned char)n;
    map_image();
    // The frames of the recovered functions.
    if (mmap((void *)0x50000000, 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) != (void *)0x50000000) return 9;
    for (unsigned n = 0; n < sizeof inputs / sizeof *inputs; ++n) {
        const uint32_t x = inputs[n];
%s    }
    return 0;
}
"""


def build(clang, fixture, target, level, form, directory):
    """The image, and one with the same layout that names its functions."""
    options = FORMS[form] if target in ELF_TARGETS else []
    def link(name, flags):
        image, macho = directory / name, target.startswith("macho")
        run(clang, *TARGETS[target], *flags, *(["-c"] if macho else []), f"-{level}", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-w", fixture,
            "-o", image.with_suffix(".o") if macho else image)
        if macho:
            run(*linker(clang, target), "-install_name", "@rpath/image.dylib", "-o", image, image.with_suffix(".o"))
        return image
    named = link("named", [flag for flag in options if flag != "-s"])
    return (link("image", options) if "-s" in options else named), named


def recovered(tool, image, named):
    """The text of each function, by its name, and the script that gives it."""
    rows = [line.split("\t") for line in run(tool, named, "functions").splitlines()]
    starts = {row[1].lstrip("_"): row[0] for row in rows if len(row) > 2 and row[1].lstrip("_") in CASES}
    script = image.with_suffix(".txt")
    script.write_text("".join(f"decompile {starts[name]}\n" for name in CASES), encoding="utf-8")
    return dict(zip(CASES, re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, image, "--script", script))[1:], strict=True)), script


def reopened(tool, image, texts, script):
    """What is wrong with the text from a saved project."""
    project = image.with_suffix(".mint")
    problems = [f"{step} has another text" for step in ("the new project", "the saved project")
                if not run(tool, image, "--project", project, "--script", script).endswith("".join(texts.values()))]
    return problems + ([] if "mode=restored" in run(tool, image, "--project", project, "summary") else ["the saved analysis is not used"])


def difference(target, level, name, text):
    """What is wrong with the list of cases, or nothing."""
    switches = re.findall(r"(?m)^ *switch \(.*$", text)
    if len(switches) != len(CASES[name]):
        return f"{len(switches)} switches"
    if not all("table indices, not a proven list" in line for line in switches) or OPEN not in text or "Decompilation status: complete" in text:
        return "nothing limits the index, but the list is shown as proved"
    # The number of cases: a value that the first one names again belongs to the switch inside it.
    found = sorted(int(value) for value in re.findall(r"(?m)^ *case (\d+)ULL:", text))
    wanted = sorted(value for values in CASES[name] for value in values)
    if found == wanted:
        return None
    # Without optimization the places between the cases lead to the code that comes next, and on Windows and macOS to a trap.
    filled = sorted(value for values in CASES[name] for value in range(max(values) + 1))
    if (level == "O0" or target in ("pe64_arm", "macho_arm64", "macho_x86_64")) and found == filled:
        return None
    return f"cases {found}, expected {wanted}"


def executed(native, target, image, texts, fixture, directory):
    """Runs the recovered functions next to the source. The lines that differ."""
    units = []
    for name, text in texts.items():
        text = re.sub(r"(?m)^    (uint\w+_t) (in_\w*sp|in_\w+);$", lambda match: f"    {match[1]} {match[2]} = ({match[1]}){'0x50008000' if match[2].endswith('sp') else '0x5a5a'};", text)
        units.append(re.sub(rf"(?m)^(\w+) _?(?:{name}|sub_[0-9a-f]+)\(", rf"static \1 text_{name}(", text))
    rows = ""
    for name, call in CALLS.items():
        values = CASES[name][0] if name != "twice" else range(13)
        header = re.search(rf"(?m)^static \w+ text_{name}\((.*)\) \{{$", units[list(texts).index(name)])
        if header is None or header[1].count(",") != (2 if name in ("twice", "far_apart") else 1):
            return [f"{name}: unexpected header {header and header[1]}"]
        rows += f"        for (uint32_t kind = 0; kind <= {max(values)}; ++kind) if (UINT32_C({sum(1 << value for value in values):#x}) >> kind & 1) {{\n"
        rows += f"            const uint32_t a = (uint32_t)({call.format(name)}), b = (uint32_t)({call.format(f'text_{name}')});\n"
        rows += f'            if (a != b) printf("{name}(%u) of %x: %x, expected %x\\n", kind, x, b, a);\n        }}\n'
    source = directory / "text.c"
    source.write_text(HOST % ("(uint64_t)(int64_t)(int32_t)" if target == "riscv64" else "(uint32_t)", fixture, mapped_image(image), "\n".join(units), ", ".join(f"{value:#x}u" for value in VALUES), rows), encoding="utf-8")
    run(*native, "-O1", "-w", "-Wno-int-conversion", "-fwrapv", "-fsigned-char", *PLACED, "-I", SUPPORT, source, "-o", source.with_suffix(""))
    result = subprocess.run([str(source.with_suffix(""))], capture_output=True, text=True, timeout=60, check=False)
    return result.stdout.splitlines() + ([f"the program ends with {result.returncode}"] if result.returncode else [])


def check(arguments, native, target, level, form, directory):
    directory = directory / f"{target}-{level}-{form}"
    directory.mkdir()
    try:
        image, named = build(arguments.clang, arguments.fixture, target, level, form, directory)
        texts, script = recovered(arguments.tool, image, named)
        problems = [f"{name}: {problem}" for name, text in texts.items() if (problem := difference(target, level, name, text))]
        problems += reopened(arguments.tool, image, texts, script)
        # The host has the other byte order than one target, and the program puts an image where the first form is. The linker
        # of the NDK can place no Mach-O file.
        if native and not problems and target != "aarch64_be" and form != "stripped" and not target.startswith("macho"):
            problems = executed(native, target, image, texts, arguments.fixture, directory)
    except RuntimeError as error:
        problems = [str(error)[:1500]]
    return [f"{target} {level} {form}: {problem}" for problem in problems]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("compiler")
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only", help="a pattern for TARGET-LEVEL-FORM")
    parser.add_argument("--keep", type=Path)
    arguments = parser.parse_args()
    arguments.tool, arguments.fixture = arguments.tool.resolve(), arguments.fixture.resolve()
    native = native_command(arguments.compiler)
    jobs = [(target, level, form) for target in TARGETS for level in LEVELS for form in (FORMS if target in ELF_TARGETS else ["shared"])]
    jobs = [job for job in jobs if not arguments.only or re.search(arguments.only, "-".join(job))]
    with tempfile.TemporaryDirectory(prefix="mint-switches-") as temporary, ThreadPoolExecutor(4) as pool:
        problems = [line for lines in pool.map(lambda job: check(arguments, native, *job, arguments.keep or Path(temporary)), jobs) for line in lines]
    for problem in problems:
        print(f"open switches: {problem}", file=sys.stderr)
    print(f"{len(jobs)} images, {len(jobs) * len(CASES)} functions, {len(problems)} problems{'' if native else ', nothing was run on this computer'}")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
