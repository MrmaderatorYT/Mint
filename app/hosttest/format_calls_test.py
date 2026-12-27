"""Calls with a literal format, such as those of printf (BLK-48 and BLK-55).

The format names the arguments that the prototype of the function does not. On every target the recovered text has to
show each of them, in the place where that target passes it: in a register, in a pair of them or on the stack. The
recovered functions run next to the source of the fixture, and both have to print the same. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from semantic_differential_test import mapped_image, run
from x86_instructions_test import native_command

SUPPORT = Path(__file__).resolve().parents[2] / "docs" / "user"
LEVELS = ("O0", "O1", "O2", "Os")
ELF = ["-shared", "-fPIC", "-nostdlib", "-fuse-ld=lld", "-Wl,-Bsymbolic", "-Wl,--image-base=0x30000000"]
# The recovered program, its literals and the image lie below 4 GiB, so the address of each of them fits into 32 bits.
PLACED = ["-Wl,-pagezero_size,0x4000,-no_pie,-image_base,0x10000000"] if sys.platform == "darwin" else ["-no-pie"]
# The options, the bytes of a word, and the name of the C library, which chooses the contract.
TARGETS = {
    "aarch64": (["--target=aarch64-linux-android28", *ELF], 8, "libc.so"), "x86_64": (["--target=x86_64-linux-android28", *ELF], 8, "libc.so"),
    "riscv64": (["--target=riscv64-linux-android35", *ELF], 8, "libc.so"), "x86_32": (["--target=i686-linux-android28", *ELF], 4, "libc.so"),
    "arm": (["--target=armv7a-linux-androideabi28", "-marm", *ELF], 4, "libc.so"), "thumb": (["--target=armv7a-linux-androideabi28", "-mthumb", *ELF], 4, "libc.so"),
    "armhf": (["--target=armv7a-linux-gnueabihf", "-marm", "-mfpu=neon", "-mfloat-abi=hard", *ELF], 4, "libc.so.6"),
    "aarch64_be": (["--target=aarch64_be-linux-gnu", *ELF], 8, "libc.so.6"),
    # Apple puts every unnamed argument of this processor on the stack.
    "macho_arm64": (["--target=arm64-apple-macos12"], 8, "/usr/lib/libSystem.B.dylib"), "macho_x86_64": (["--target=x86_64-apple-macos12"], 8, "/usr/lib/libSystem.B.dylib"),
    "windows": (["--target=x86_64-pc-windows-msvc"], 8, ""),
}
VALUES = [(0, 0), (1, 2), (7, 3), (0x7fffffff, 0x80000000), (0xfffffff5, 14), (123456, 99), (0x80000001, 0xffffffff)]
ARGUMENTS = {"stepped": "ab4", "given": ('"%x\\n"', "b")}
# The host has the other byte order, and at this level these read a part of a word in memory.
NOT_RUN = {("aarch64_be", "O0"): {"percent", "twice", "merged_twice", "one_way", "calls_one_way", "narrow"},
           # It prints what its frame happens to hold.
           ("x86_32", "O0"): {"missing"}}
MORE = "A call can have more arguments than are shown"
OPEN = "/* This function can have more parameters than are shown. */"
CALL = re.compile(r"\(\((\w+)\(\*\)\(([^()]*)\)\)(\w+)\)\(")
HOSTED = {"printf": "print", "snprintf": "print_to", "sscanf": "scan", "__android_log_print": "log_line", "note_down": "print", "stepped": "text_stepped", "one_way": "text_one_way", "choose": "choose"}
STUBS = {"printf": "(const char *f, ...)", "snprintf": "(char *t, __SIZE_TYPE__ s, const char *f, ...)", "sscanf": "(const char *t, const char *f, ...)", "free": "(void *p)"}

HOST = """#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#ifdef DIRECT
#define CALLED(function, type) function
#else
#define CALLED(function, type) ((type)function)
#endif
uint64_t op_undefined(void) { return 0xbad0bad0bad0bad0; }
__attribute__((format(printf, 1, 2))) static uint64_t print(const char *format, ...) {
    va_list list; va_start(list, format); int size = vprintf(format, list); va_end(list); return size; }
__attribute__((format(printf, 3, 4))) static uint64_t print_to(WORD to, WORD size, const char *format, ...) {
    va_list list; va_start(list, format); int length = vsnprintf((char *)(uintptr_t)to, size, format, list); va_end(list); return length; }
static uint64_t scan(const char *from, const char *format, ...) {
    va_list list; va_start(list, format); void *to[2];
    for (int n = 0; n < 2; ++n) to[n] = (void *)(uintptr_t)va_arg(list, WORD);
    va_end(list); return sscanf(from, format, to[0], to[1]); }
static void choose(WORD place) { *(WORD *)(uintptr_t)place = (WORD)(uintptr_t)"%x and %x\\n"; }
__attribute__((format(printf, 3, 4))) static uint64_t log_line(uint32_t priority, const char *tag, const char *format, ...) {
    printf("%u %s ", priority, tag);
    va_list list; va_start(list, format); int size = vprintf(format, list); va_end(list); return size; }
"""
MAIN = """
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);  // What was printed before a crash says where it is.
%s    static const uint32_t values[][2] = {%s};
    for (unsigned n = 0; n < sizeof values / sizeof *values; ++n) {
        const uint32_t a = values[n][0], b = values[n][1];
%s    }
    return 0;
}
"""


STACK = '    if (mmap((void *)0x50000000, 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) != (void *)0x50000000) { perror("mmap"); return 1; }\n'


def unknown(target, level):
    """The functions of the fixture with a call that can have more arguments than its text shows, or that take more themselves."""
    names = {"missing", "positional", "brief", "given"}
    if target != "riscv64" or level == "O0":
        names.add("fewer")  # The others have a call for each format.
    if target in ("x86_32", "macho_arm64"):
        # Words are on the stack for the call. Its text does not ask for them, and they can be there for something else.
        names |= {"longer_note", "replaced"}
    if target == "macho_arm64" or (target, level) == ("x86_32", "O0"):
        names.add("one_by_one")
    if target == "x86_32":
        # The format waits above the words of the call, and nobody knows how many of them the callee may write.
        names |= {"loops", "handed", "filled", "left_over"}
        if level == "O0":
            names |= {"stepped", "after_call"}  # The address of a parameter is taken.
            names.remove("missing")  # The next word of the frame holds something.
    return names


def main_of(calls, before=""):
    rows = "".join(f'        printf("[{name}] ");\n        printf("= %x\\n", (unsigned)({call}));\n' for name, call in calls.items())
    return MAIN % (before, ", ".join(f"{{{a}u, {b}u}}" for a, b in VALUES), rows)


def printed(program):
    """What every function printed, by its name."""
    result = subprocess.run([str(program)], capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"{program}: exit {result.returncode} after {result.stdout[-200:]!r}")
    found = {}
    for name, text in re.findall(r"\[(\w+)\] (.*?= [0-9a-f]+)\n", result.stdout.decode("latin-1"), re.S):
        found.setdefault(name, []).append(text)
    return found


def build(clang, fixture, target, level, directory):
    options, _, library = TARGETS[target]
    image = directory / {"win": "image.dll", "mac": "image.dylib"}.get(target[:3], "image.so")
    common = [clang, *options, f"-{level}", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-ffp-contract=off", "-w"]
    if target == "windows":
        run(*common, "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,/noentry", "-mno-stack-arg-probe", fixture, "-o", image)
        return image
    android = "android" in options[0]
    # Mint knows a library by its name and by the versions of its functions.
    imports = [(library, "LIBC" if android else "GLIBC_2.17", STUBS), *([("liblog.so", "", {"__android_log_print": "(int p, const char *t, const char *f, ...)"})] if android else [])]
    libraries = []
    for number, (name, version, functions) in enumerate(imports):
        source = directory / f"provider{number}.c"
        source.write_text("".join(f"int {function}{arguments} {{ return 0; }}\n" for function, arguments in functions.items()), encoding="utf-8")
        libraries.append(directory / f"provider{number}.so")
        if target.startswith("macho"):
            run(*common, "-c", source, "-o", source.with_suffix(".o"))
            run(*linker(clang, target), "-install_name", name, "-o", libraries[-1], source.with_suffix(".o"))
        else:
            versions = source.with_suffix(".map")
            versions.write_text(f"{version} {{ global: *; }};\n", encoding="utf-8")
            run(*common, f"-Wl,-soname,{name}", *([f"-Wl,--version-script={versions}"] if version else []), source, "-o", libraries[-1])
    if target.startswith("macho"):
        run(*common, "-c", fixture, "-o", directory / "image.o")
        run(*linker(clang, target), "-install_name", "@rpath/image.dylib", "-o", image, directory / "image.o", *libraries)
    else:
        run(*common, *(["-DANDROID"] if android else []), fixture, *libraries, "-o", image)
    return image


def linker(clang, target):
    return [clang.parent / "ld64.lld", "-dylib", "-arch", target.split("_", 1)[1], "-platform_version", "macos", "12", "12", "-undefined", "dynamic_lookup", "-fixup_chains"]


def literals(fixture):
    """The texts in every function of the fixture, as the source writes them."""
    source = fixture.read_text(encoding="utf-8")
    return {name: re.findall(r'"((?:[^"\\]|\\.)*)"', body) for name, body in re.findall(r"(?ms)^EXPORT u32 (\w+)\([^)]*\) \{\n(.*?)^\}", source)}


def wrong_widths(clang, source):
    """The arguments that are not as wide as the format asks. Calls through a type of their own are checked as direct ones."""
    result = subprocess.run([str(clang), "--target=x86_64-linux-android28", "-fsyntax-only", "-Weverything", "-Wno-everything", "-Wformat", "-DDIRECT", "-I", str(SUPPORT), str(source)],
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(result.stderr[:3000])
    found = re.findall(r"warning: format specifies type '([^']+)' but the argument has type '([^']+)'[^\n]*\n([^\n]*)", result.stderr)
    # A text at an address that only the program computes is a number in the recovered source.
    eight = re.compile(r"(unsigned )?long( long)?|u?int64_t")
    return [f"{asked} gets {given}: {line.strip()[:300]}" for asked, given, line in found if asked != "char *" and not (eight.fullmatch(asked) and eight.fullmatch(given))]


def idle(text):
    """The lines that calculate something nobody reads. A call and a load can matter without a reader, and a slot of the frame can
    hold what a register had on entry."""
    words = re.findall(r"\w+", text)
    lines = re.findall(r"(?m)^ +(?!mint_stack_)(\w+) = (.*);$", text)
    return [f"{name} = {value}" for name, value in lines if words.count(name) == 2 and not re.search(r"\*\)|\*mint_|\w\(", value)]


def recovered(text, name):
    """The text of a function as C for the host. Its frame lies below 4 GiB, where every target can address it."""
    # The text does not move the stack pointer for the functions that it calls, so the one that is called has its own.
    stack = 0x50004000 if name in ("stepped", "one_way") else 0x50008000
    def value(match):
        kind, register = match.group(1), match.group(2)
        number = stack if register in ("in_sp", "in_esp", "in_rsp") else 0 if register in ("in_frm", "in_fpcr", "in_fpscr") else 0x5a5a
        return f"    {kind} {register} = ({kind}){number:#x};"
    text = re.sub(r"(?m)^    (uint\w+_t) (in_\w+);$", value, text)
    text = re.sub(r"(?m)^    uint16_t in_fpcw = .*;$", "    uint16_t in_fpcw = 0x37f;", text)
    def called(match):
        plain = re.sub(r"^(?:__ThumbV7PILongThunk_|_(?!_))|_plt$", "", match.group(3))
        return f"CALLED({HOSTED.get(plain, match.group(3))}, {match.group(1)}(*)({match.group(2)}))("
    return re.sub(rf"(?m)^(\w+) _?{name}\(", rf"static \1 text_{name}(", CALL.sub(called, text))


def check(arguments, native, expected, target, level, directory):
    directory = directory / f"{target}-{level}"
    directory.mkdir()
    word = TARGETS[target][1]
    image = build(arguments.clang, arguments.fixture, target, level, directory)
    listed = {}
    for line in run(arguments.tool, image, "functions").splitlines():
        if line.startswith("0x"):
            address, name = line.split("\t")[:2]
            listed[name.removeprefix("_") if target.startswith("macho") else name] = address
    wanted = [name for name in expected if name in listed]
    script = directory / "script.txt"
    script.write_text("".join(f"decompile {listed[name]}\n" for name in wanted), encoding="utf-8")
    texts = dict(zip(wanted, re.split(r"(?m)^(?=/\* Decompilation status: )", run(arguments.tool, image, "--script", script))[1:], strict=True))
    problems, units, calls, more = [], [], {}, []
    for name, text in texts.items():
        # Where the format is one of several, or nobody knows what a call left of its address, the text has another value.
        if name not in ("either", "merged", "handed", "filled", "left_over", "given") and not (target == "x86_32" and name in unknown(target, level)):
            if lost := [literal for literal in arguments.literals[name] if "%" in literal or "\\n" in literal if f'"{literal}"' not in text]:
                problems.append(f"{target} {level} {name}: the text does not show {lost}\n{text[:3500]}")
        if name not in unknown(target, level):
            problems += [f"{target} {level} {name}: nobody reads {line}\n{text[:3500]}" for line in idle(text)]
        # RISC-V extends the sign of every number. The format asks for 32 bits, so the text does not show it.
        if re.search(r'"(?:, .*)?, \(uint32_t\)\(\(uint64_t\)\(int32_t\)\w+\)', text):
            problems.append(f"{target} {level} {name}: the sign of an argument\n{text[:3500]}")
        unit = recovered(text, name)
        header = re.search(rf"(?m)^static \w+ text_{name}\((.*)\) \{{$", unit)
        count = 0 if header.group(1) == "void" else header.group(1).count(",") + 1
        if MORE in text or (OPEN in text and count < len(ARGUMENTS.get(name, "ab"))):
            more.append(name)
            if name not in unknown(target, level):
                problems.append(f"{target} {level} {name}: not every argument is known\n{text[:3500]}")
            continue
        if name in unknown(target, level):
            problems.append(f"{target} {level} {name}: every argument is known now, so `unknown` can go without it\n{text[:3500]}")
        if name in NOT_RUN.get((target, level), ()):
            continue
        units.append(unit)
        signed = "(uint64_t)(int64_t)(int32_t)" if target == "riscv64" else ""
        calls[name] = f"text_{name}(" + ", ".join(f"{signed}{argument}" for argument in ARGUMENTS.get(name, "ab")[:count]) + ")"
    if native and calls:
        source = directory / "text.c"
        placed = mapped_image(image) if image.suffix == ".so" and target != "aarch64_be" else "static void map_image(void) {}\n"
        source.write_text(f"#define WORD uint{word * 8}_t\n" + HOST + '#include "mint_pseudo_c.h"\n' + placed + "\n".join(units) +
                          main_of(calls, STACK + "    map_image();\n"), encoding="utf-8")
        problems += [f"{target} {level}: {what}" for what in wrong_widths(arguments.clang, source)]
        try:
            run(*native, "-O1", "-w", "-Wno-int-conversion", "-fwrapv", "-fsigned-char", *PLACED, "-I", SUPPORT, source, "-o", source.with_suffix(""))
            mine = printed(source.with_suffix(""))
        except RuntimeError as error:
            return target, level, more, [*problems, f"{target} {level}: {str(error)[:3000]}"]
        for name in calls:
            if mine.get(name) != expected[name]:
                wrong = next((f"{a!r}, expected {b!r}" for a, b in zip(mine.get(name, []), expected[name]) if a != b), "missing output")
                problems.append(f"{target} {level} {name}: {wrong}\n{texts[name][:3500]}")
    return target, level, more, problems


def kept_names(tool, image):
    """What the user named has that name in a call, also where the text of the format or a cast could take its place."""
    addresses = {name: address for address, name in (line.split("\t")[:2] for line in run(tool, image, "functions").splitlines() if line.startswith("0x"))}
    edits = [f"edit {addresses['sscanf@plt']} name parse_text", f"decompile {addresses['scanned']}"]
    for function in ("named", "narrow"):
        rows = [line.split("\t") for line in run(tool, image, "locals", addresses[function]).splitlines()[1:]]
        edits += [f"local {addresses[function]} {row[0]} {function}_{number}" for number, row in enumerate(rows) if row[3:] == ["8", "ssa"] and ":at" in row[0]]
        edits.append(f"decompile {addresses[function]}")
    # The declaration leaves a register out that the call passes on.
    edits += [f"edit {addresses['read_again']} prototype uint32_t(uint32_t a)", f"decompile {addresses['read_again']}", f"decompile {addresses['frees']}"]
    script = image.with_suffix(".edits")
    script.write_text("\n".join(edits) + "\n", encoding="utf-8")
    text = run(tool, image, "--project", image.with_suffix(".mint"), "--script", script)
    name, value = r"named_\d+", r"\(uint32_t\)narrow_\d+"
    wanted = {"a function with another name still scans": r'\)parse_text\)\("12 7f", "%d %x", (?!.*\(uint32_t\)).*\);',
              "a value that the condition asks for": r"(v\w+) = .*free_plt\)\(a_x0\);\n +if \(\1 != 0x0\) \{\n.*free_plt\)\(\1\);",
              "an argument that nobody declared": rf'{MORE}(?s:.*)printf_plt\)\("%d stays\\n"\)',
              "a format and a text with names": rf"printf_plt\)\({name}, {name}, ", "short values with names": rf"printf_plt\)\(narrow_\d+, {value}, {value}, {value}, {value}\);"}
    return [f"{what}\n{text[-6000:]}" for what, pattern in wanted.items() if not re.search(pattern, text)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("compiler")
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only", help="a pattern for TARGET-LEVEL")
    parser.add_argument("--keep", type=Path)
    arguments = parser.parse_args()
    arguments.tool, arguments.fixture = arguments.tool.resolve(), arguments.fixture.resolve()
    arguments.literals = literals(arguments.fixture)
    native = native_command(arguments.compiler)
    with tempfile.TemporaryDirectory(prefix="mint-formats-") as temporary, ThreadPoolExecutor(4) as pool:
        directory = arguments.keep or Path(temporary)
        names = re.findall(r"(?m)^EXPORT u32 (\w+)\(", arguments.fixture.read_text(encoding="utf-8"))
        source = directory / "source.c"
        source.write_text("#define WORD uintptr_t\n" + HOST + "#define HOST 1\n#define ANDROID 1\n#define EXPORT static\n#define note_down print\n#define printf print\n#define snprintf(to, ...) print_to((uintptr_t)(to), __VA_ARGS__)\n"
                          f'#define sscanf scan\n#define __android_log_print log_line\n#include "{arguments.fixture}"\n#undef printf\n' +
                          main_of({name: f"{name}({', '.join(ARGUMENTS.get(name, 'ab'))})" for name in names}), encoding="utf-8")
        run(arguments.compiler, "-O1", "-w", "-Wno-int-conversion", "-fwrapv", "-fsigned-char", source, "-o", source.with_suffix(""))
        expected = printed(source.with_suffix(""))
        jobs = [(target, level) for target in TARGETS for level in LEVELS if not arguments.only or re.search(arguments.only, f"{target}-{level}")]
        problems = []
        for target, level, more, wrong in pool.map(lambda job: check(arguments, native, expected, *job, directory), jobs):
            print(f"{target} {level}: open {' '.join(more) or 'nothing'}{', ' + str(len(wrong)) + ' problems' if wrong else ''}")
            problems += wrong
        if ("aarch64", "O2") in jobs:
            problems += kept_names(arguments.tool, directory / "aarch64-O2" / "image.so")
    print("\n".join(problems))
    print(f"{len(jobs)} images, {len(problems)} problems{'' if native else ', nothing was run on this computer'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
