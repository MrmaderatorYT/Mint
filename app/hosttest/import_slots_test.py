"""Calls through the pointers that the loader fills (BLK-23).

A call of a function from another library reads its address from a slot, itself or in a stub. Both ways have to show the
same import with the same arguments. A pointer that the program can change, or one of two imports, has no name. On
AArch64 and x86-64 the recovered functions run next to the original ones. The images are only read.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from semantic_differential_test import IMAGE_BASE, PRELUDE, mapped_image, recovered_unit, run

ELF = {
    "aarch64": ["--target=aarch64-linux-android28"], "x86_64": ["--target=x86_64-linux-android28"],
    "arm": ["--target=armv7a-linux-androideabi28", "-marm"], "thumb": ["--target=armv7a-linux-androideabi28", "-mthumb"],
    "x86_32": ["--target=i686-linux-android28"], "riscv64": ["--target=riscv64-linux-android35"],
}
PE = {"pe64": ("x86_64", "x64"), "pe32": ("i686", "x86"), "pe64_arm": ("aarch64", "arm64")}
MACHO = {"macho_x86_64": "x86_64", "macho_arm64": "arm64"}
LIBRARIES = {  # What provides the imports: the project's own library and the platform's.
    "elf": [("libdep.so", "", ["dep_mix", "dep_next", "dep_other", "dep_note"]), ("libc.so", "LIBC", ["memcpy", "strlen", "exit"])],
    "pe": [("dep.dll", "", ["dep_mix", "dep_next", "dep_other", "dep_note"]), ("VCRUNTIME140.dll", "", ["memcpy"]),
           ("ucrtbase.dll", "", ["strlen"]), ("api-ms-win-crt-runtime-l1-1-0.dll", "", ["exit"]), ("KERNEL32.dll", "", ["ExitProcess"])],
    "macho": [("@rpath/libdep.dylib", "", ["dep_mix", "dep_next", "dep_other", "dep_note"]), ("/usr/lib/libSystem.B.dylib", "", ["memcpy", "strlen", "exit"])],
}
MIX, NEXT, NOTE = ("dep_mix", 3), ("dep_next", 1), ("dep_note", 2)
CALLS = {
    "one": [MIX], "three": [MIX, MIX, MIX], "in_loop": [MIX], "last": [NEXT], "either_way": [NEXT, MIX], "noted": [NOTE],
    "copied": [("strlen", 1), ("memcpy", 3)], "stops": [("exit", 1)], "stops_last": [NOTE, ("exit", 1)], "behind": [], "kept": [NEXT],
}
UNNAMED = ("chosen", "variable")  # Their target is not one import.
EXECUTED = {"aarch64": ("a_x0", "a_x1"), "x86_64": ("a_rdi", "a_rsi")}
STACK = ("x86_32", "pe32")  # Arguments on the stack are only listed when a contract or a declaration has them.
KNOWN = ("exit", "strlen", "memcpy")
HEADER = re.compile(r"(?m)^(\w+) (\w+)\((.*)\) \{$")
CALL = re.compile(r"\(\([\w *]+\(\*\)\(([^()]*)\)\)(\w+)\)\(")
OPEN = re.compile(r"/\* partial: ((?:Indirect|Unresolved indirect|Discovery|Unmodel)[^\n]*)")
FREESTANDING = ["-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-w"]


def elf_image(clang, fixture, target, slots, level, directory):
    flags = [*ELF[target], "-shared", "-nostdlib", "-fuse-ld=lld", "-fPIC"]
    libraries = []
    for name, version, symbols in LIBRARIES["elf"]:
        source, library = directory / f"{name}.c", directory / name
        source.write_text("".join(f"void {symbol}(void) {{}}\n" for symbol in symbols), encoding="utf-8")
        options = [f"-Wl,-soname,{name}"]
        if version:
            script = directory / f"{name}.map"
            script.write_text(f"{version} {{ global: {'; '.join(symbols)}; }};\n", encoding="utf-8")
            options.append(f"-Wl,--version-script={script}")
        run(clang, *flags, *options, *FREESTANDING, source, "-o", library)
        libraries.append(library)
    image = directory / "image.so"
    run(clang, *flags, f"-{level}", *(["-DSLOTS", "-fno-plt"] if slots else []), f"-Wl,--image-base={IMAGE_BASE:#x}" if target in EXECUTED else "-Wl,-z,now",
        *FREESTANDING, fixture, *libraries, "-o", image)
    return image


def pe_image(clang, fixture, target, slots, level, directory):
    arch, machine = PE[target]
    libraries = []
    for index, (name, _, symbols) in enumerate(LIBRARIES["pe"]):
        definition, library = directory / f"{index}.def", directory / f"{index}.lib"
        definition.write_text(f"LIBRARY {name}\nEXPORTS\n" + "".join(f" {symbol}\n" for symbol in symbols), encoding="utf-8")
        run(clang.parent / "llvm-lib", f"/machine:{machine}", f"/def:{definition}", f"/out:{library}")
        libraries.append(library)
    image = directory / "image.dll"
    run(clang, f"--target={arch}-pc-windows-msvc", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,/noentry", f"-{level}",
        *(["-DSLOTS", "-DIMPORT=__declspec(dllimport)"] if slots else []), *FREESTANDING, fixture, *libraries, "-o", image)
    return image


def macho_image(clang, fixture, target, slots, level, directory):
    arch = MACHO[target]
    common = ["-arch", arch, "-platform_version", "macos", "12", "12", "-dylib", "-undefined", "dynamic_lookup"]
    libraries = []
    for index, (name, _, symbols) in enumerate(LIBRARIES["macho"]):
        source = directory / f"{index}.c"
        source.write_text("".join(f"void {symbol}(void) {{}}\n" for symbol in symbols), encoding="utf-8")
        run(clang, f"--target={arch}-apple-macos12", *FREESTANDING, "-c", source, "-o", source.with_suffix(".o"))
        run(clang.parent / "ld64.lld", *common, "-install_name", name, "-o", source.with_suffix(".dylib"), source.with_suffix(".o"))
        libraries.append(source.with_suffix(".dylib"))
    code, image = directory / "image.o", directory / "image.dylib"
    run(clang, f"--target={arch}-apple-macos12", f"-{level}", *(["-DSLOTS", "-fno-plt"] if slots else []), *FREESTANDING, "-c", fixture, "-o", code)
    run(clang.parent / "ld64.lld", *common, "-install_name", "@rpath/image.dylib", "-o", image, code, *libraries)
    return image


def reports_of(tool, image, names, directory):
    symbols = {}
    for line in run(tool, image, "functions").splitlines():
        if line.startswith("0x"):
            address, name = line.split("\t")[:2]
            symbols.setdefault(name.lstrip("_"), address)
    missing = sorted(set(names) - set(symbols))
    if missing:
        raise RuntimeError(f"functions not discovered: {missing}")
    script = directory / "script.txt"
    script.write_text("".join(f"decompile {symbols[name]}\n" for name in names), encoding="utf-8")
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, image, "--script", script))[1:]
    if len(reports) != len(names):
        raise RuntimeError(f"expected {len(names)} reports, got {len(reports)}")
    return dict(zip(names, reports)), symbols


def calls_in(target, report):
    """Name and number of arguments of every call. A stub, or a thunk of the linker, is the import it leads to."""
    shown = Counter()
    for types, name in CALL.findall(report):
        name = re.sub(r"^__\w+Thunk_", "", name.removesuffix("_plt"))
        if target in MACHO and not name.startswith("_"):
            name += " without the underscore"
        shown[name.removeprefix("_"), 0 if types in ("", "void") else types.count(",") + 1] += 1
    return shown


def execute(compiler, fixture, target, image, reports, directory):
    """Runs the recovered functions next to the original ones, with the same library."""
    first, second = EXECUTED[target]
    names = [name for name in CALLS if name not in ("stops_last", "kept")]
    imports = [symbol for _, _, symbols in LIBRARIES["elf"] for symbol in symbols]
    externs = "".join(f"extern void {name}(void);\n#define {name}_plt {name}\n" for name in imports if name.startswith("dep_"))
    externs += "".join(f"#define {name}_plt {name}\n" for name in imports if not name.startswith("dep_"))
    declarations, checks, objects = "", "", []
    for name in names:
        header = HEADER.search(reports[name])
        source = directory / f"{name}.c"
        source.write_text(PRELUDE + externs + f"#define op_trap __builtin_trap\n#define {name} rec_{name}\n" + recovered_unit(target, name, reports[name]), encoding="utf-8")
        run(compiler, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", "-c", source, "-o", source.with_suffix(".o"))
        objects.append(source.with_suffix(".o"))
        declarations += f"extern {header[1]} rec_{name}({header[3]});\n"
        pointer = {"noted": "word", "copied": "char"}.get(name)
        arguments = lambda side: [f"({pointer} *)memory[{side}]" if pointer else "values[i]", "(const char *)&texts[j % 4]" if name == "copied" else "values[j]"]
        shown = [part.split()[-1] for part in header[3].split(", ") if part != "void"]
        given = dict(zip((first, second), (f"(uintptr_t){argument}" for argument in arguments(1))))
        original = f"{name}({', '.join(arguments(0)[:2 if name in ('in_loop', 'noted', 'copied') else 1])})"
        recovered = f"rec_{name}({', '.join(given.get(register, '0') for register in shown)})"
        result = "{}; {};" if name == "noted" else "x = {}; y = {};"
        checks += (f"  for (unsigned i = 0; i < 10; ++i) for (unsigned j = 0; j < 10; ++j) {{ uintptr_t x = 0, y = 0; reset(); {result.format(original, recovered)}\n"
                   f"    if (x != y || memcmp(memory[0], memory[1], sizeof memory[0])) {{ printf(\"{name}(%u, %u): %llx instead of %llx\\n\", i, j, (unsigned long long)y, (unsigned long long)x); break; }} }}\n")
    harness = directory / "main.c"
    harness.write_text(PRELUDE + """
#include <string.h>
#define exit(code) __builtin_trap()
static const uintptr_t values[] = {0, 1, 2, 3, 5, 8, 21, 64, 99, 100};
static const char texts[4][16] = {"", "a", "seven b", "another text"};
static uintptr_t memory[2][8];
static void reset(void) { for (unsigned i = 0; i < 16; ++i) memory[i / 8][i % 8] = i % 8 * 0x1111u + 5; }
uint64_t op_undefined() { return 0xdeadbeefcafef00dull; }
uintptr_t dep_mix(uintptr_t a, uintptr_t b, uintptr_t c) { return a * 31 + b * 7 + c * 3 + 1; }
uintptr_t dep_next(uintptr_t a) { return a * 5 + 9; }
uintptr_t dep_other(uintptr_t a) { return a * 11 + 2; }
void dep_note(uintptr_t *at, uintptr_t value) { at[0] = value * 13 + 1; at[1] ^= value; }
""" + re.sub(r"(?m)^IMPORT .*\(int\).*$|^IMPORT .*(memcpy|strlen).*$", "", fixture.read_text(encoding="utf-8")) + "#undef exit\n" +
                       declarations + mapped_image(image) + "int main(void) { map_image();\n" + checks + "  return 0; }\n", encoding="utf-8")
    program = directory / "program"
    run(compiler, "-std=gnu11", "-O1", "-w", "-fno-builtin", harness, *objects, "-o", program)
    result = subprocess.run([str(program)], capture_output=True, text=True, timeout=60, check=False)
    if result.returncode:
        return len(names), [f"the program stopped with {result.returncode}: {result.stdout[-300:]}"]
    return len(names), [f"{line}\n{reports[line.split('(')[0]]}" for line in result.stdout.splitlines()]


def follow_ups(tool, clang, target, image, symbols, report, directory):
    """The other views of one call, and a declaration for its import."""
    problems = []
    slot = re.search(r"dep_mix \(slot (0x[0-9a-f]+)\)", report)
    if slot is None:
        return ["the report does not say which slot the loader fills"]
    if target in ELF:
        recorded = {int(line.split()[0], 16) for line in run(clang.parent / "llvm-readelf", "-rW", image).splitlines() if re.search(r"\bdep_mix\b", line)}
        if int(slot[1], 16) not in recorded:
            problems.append(f"slot {slot[1]} is not one of {sorted(map(hex, recorded))}")
    listing = [line for line in run(tool, image, "listing", symbols["one"]).splitlines() if line.startswith("0x")][:40]
    if not any(line.split("\t")[-1].split("!")[-1].lstrip("_") == "dep_mix" for line in listing):
        problems.append("no import name in the listing:\n" + "\n".join(listing[:12]))
    if "import call" not in run(tool, image, "refs", slot[1]):
        problems.append("no reference from the call to the slot")
    called = run(tool, image, "xrefs", symbols["either_way"])
    if sorted(re.findall(r"(\w+)  \(import\)$", called, re.M)) not in (["dep_mix", "dep_next"], ["_dep_mix", "_dep_next"]) or "indirect branch" in called:
        problems.append("the imports are not among the callees:\n" + called)
    typed = run(tool, image, "--project", directory / "typed.mint", "--script", (directory / "typed.txt"))
    if not re.search(r"\(\(\w+\(\*\)\(void ?\*, \w+, \w+\)\)_?dep_mix\)\(", typed):
        problems.append("the declaration of the import does not reach its call:\n" + typed)
    return problems


def check(tool, compiler, clang, fixture, target, slots, level, directory):
    directory.mkdir(parents=True)
    build = elf_image if target in ELF else pe_image if target in PE else macho_image
    image = build(clang, fixture, target, slots, level, directory)
    names = [*CALLS, *(name for name in UNNAMED if target not in PE or name != "variable")]
    reports, symbols = reports_of(tool, image, names, directory)
    problems, executed = [], 0
    for name in names:
        shown = calls_in(target, reports[name])
        if name in UNNAMED:
            known = [call for call, _ in shown if call.startswith("dep_")]
            if known or "Library memory contracts" in reports[name]:
                problems.append(f"{name}: shown as a call of {known}\n{reports[name]}")
            continue
        wanted = Counter((call, 0 if target in STACK and call not in KNOWN else count) for call, count in CALLS[name])
        if name == "stops_last" and target in ("pe64", "pe64_arm"):
            wanted = Counter([NOTE, ("ExitProcess", 1)])
        if name == "either_way" and target in ("arm", "thumb") and ("dep_next", 0) in shown:
            continue  # A conditional instruction sets the argument, and both calls get the register.
        if shown != wanted:
            problems.append(f"{name}: {dict(shown)} instead of {dict(wanted)}\n{reports[name]}")
        for reason in OPEN.findall(reports[name]):
            problems.append(f"{name}: {reason[:160]}")
    if "memcpy" not in (re.search(r"Library memory contracts: (.*)", reports["copied"]) or [""])[0]:
        problems.append(f"copied: no contract of the library\n{reports['copied']}")
    if "0x55" in reports["stops_last"]:
        problems.append(f"stops_last: runs into the next function\n{reports['stops_last']}")
    if slots:
        slot = re.search(r"dep_mix \(slot (0x[0-9a-f]+)\)", reports["one"])
        (directory / "typed.txt").write_text((f"edit {slot[1]} prototype uint32_t(void* a, uint32_t b, uint32_t c)\n" if slot else "") +
                                             f"decompile {symbols['one']}\n", encoding="utf-8")
        problems += [f"one: {problem}" for problem in follow_ups(tool, clang, target, image, symbols, reports["one"], directory)]
        if not re.search(r"\*\(uint(32|64)_t\*\)0x[0-9a-f]+", reports["kept"]):
            problems.append(f"kept: the pointer that is stored is not read\n{reports['kept']}")
    if target in EXECUTED and not problems:
        executed, wrong = execute(compiler, fixture, target, image, reports, directory)
        problems += wrong
    return executed, problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool"); parser.add_argument("compiler")
    parser.add_argument("clang", type=Path); parser.add_argument("fixture", type=Path)
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    jobs = [(target, slots, level) for target in (*ELF, *PE, *MACHO) for slots in (True, False) for level in ("O1", "O2")]
    jobs = [job for job in jobs if args.only in f"{job[0]}-{'slots' if job[1] else 'stubs'}-{job[2]}"]
    with tempfile.TemporaryDirectory(prefix="mint-imports-") as temporary:
        def one(job):
            target, slots, level = job
            label = f"{target}-{'slots' if slots else 'stubs'}-{level}"
            try:
                executed, problems = check(args.tool, args.compiler, args.clang, args.fixture, target, slots, level, (args.keep or Path(temporary)) / label)
            except (RuntimeError, SystemExit) as error:
                executed, problems = 0, [str(error)[-1500:]]
            return executed, [f"{label} {problem}" for problem in problems]
        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(one, jobs))
    problems = [problem for _, found in outcomes for problem in found]
    print(f"{len(jobs)} images, {sum(executed for executed, _ in outcomes)} recovered functions executed, {len(problems)} problems")
    for problem in problems[:12]:
        print(f"import slots: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
