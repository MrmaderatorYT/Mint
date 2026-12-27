"""Arguments that a jump at the end of a function leaves for the next one (BLK-96).

The next function finds them on the stack where the caller of the first one has put them, or in the same registers. When
Mint knows how many it takes, the header of the first function and all calls of it have to show them. Otherwise the text
has to say that there can be more. The most common case is a program for 32-bit Windows that calls an import without
`dllimport`: the linker gives it a small function that only jumps to the import. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sys
import tempfile

from semantic_differential_test import run

LEVELS = ("O0", "O1", "O2", "Os")
WINDOWS = {"i686": "i386", "x86_64": "i386:x86-64", "aarch64": "arm64"}  # The names for llvm-dlltool.
LINUX = {"i686": ["--target=i686-linux-gnu"], "x86_64": ["--target=x86_64-linux-gnu"], "aarch64": ["--target=aarch64-linux-gnu"],
         "arm": ["--target=armv7a-linux-gnueabihf", "-marm"], "thumb": ["--target=armv7a-linux-gnueabihf", "-mthumb"],
         "riscv64": ["--target=riscv64-linux-gnu"], "riscv32": ["--target=riscv32-linux-gnu"]}
FLAGS = ["-fno-builtin", "-ffreestanding", "-fno-stack-protector", "-w"]
# The imports that nobody knows, with their number of arguments. TAKES: on 32-bit Windows they take them off the stack.
UNKNOWN = {"none0": 0, "some3": 3, "some9": 9, "takes3": 3, "takes2": 2, "takes1": 1}
TAKES = ("takes3", "takes2", "takes1")
OTHERS = {"memcpy": 3, "pointer": 3}
DATA = "int cell;\nint (*pointer)(int, int, int);\n"
MORE = "A call can have more arguments than are shown"
LONGER = "This function can have more parameters than are shown."
HEADER = re.compile(r"(?m)^\w+ \w+\(([^()]*)\) \{$")
CALL = re.compile(r"\(\(\w+\(\*\)\([^()]*\)\)(\w+)\)\(")


def source_functions(fixture):
    """What the source says about each function: the word in front of it, `__stdcall` or not, the number of its parameters."""
    found = {}
    for kind, result, name, inside in re.findall(r"(?m)^(EXACT|OPEN|TAKEN|CALLER) ([\w *]*?)(\w+)\(([^)]*)\) \{", fixture.read_text(encoding="utf-8")):
        found[name] = (kind, "STD" in result, 0 if inside == "void" else inside.count(",") + 1)
    return found


def source_calls(fixture):
    """The arguments that the callers pass, by the callee: a number where the source has one, None elsewhere."""
    found = {}
    lines = [line.split("{", 1)[1] for line in fixture.read_text(encoding="utf-8").splitlines() if line.startswith("CALLER ")]
    for line in lines:
        for match in re.finditer(r"\b(\w+)\(", line):
            values = arguments_at(line, match.end())
            found.setdefault(match[1], []).append([int(value) if value.isdigit() else None for value in values])
    return found


def arguments_at(text, start):
    """The arguments of a call, split at the commas that belong to it. `start` is behind the parenthesis."""
    parts, depth, begin = [], 0, start
    for token in re.compile(r'"(?:\\.|[^"\\])*"|[()]|,').finditer(text, start):
        depth += (token[0] == "(") - (token[0] == ")")
        if (token[0] == "," and depth == 0) or depth < 0:
            parts.append(text[begin:token.start()].strip())
            begin = token.end()
        if depth < 0:
            return [part for part in parts if part]
    raise RuntimeError("a call without its closing parenthesis")


def compiled(clang, fixture, flags, level, directory):
    data = directory / "data.c"
    data.write_text(DATA, encoding="utf-8")
    objects = [directory / "code.o", directory / "data.o"]
    for source, target in zip((fixture, data), objects):
        run(clang, *flags, *FLAGS, f"-{level}", "-c", source, "-o", target)
    return objects


def build_windows(clang, fixture, target, level, functions, directory):
    tools, short = clang.parent, target == "i686"
    libraries = []
    for library, names in (("other.dll", UNKNOWN), ("VCRUNTIME140.dll", ("memcpy",)), ("ucrtbase.dll", ("printf",))):
        definition = directory / f"{library}.def"
        lines = [f" {name}@{UNKNOWN[name] * 4}\n" if short and name in TAKES else f" {name}\n" for name in names]
        definition.write_text(f"LIBRARY {library}\nEXPORTS\n{''.join(lines)}", encoding="utf-8")
        libraries.append(directory / f"{library}.lib")
        # -k: the image has the plain names, as the one of Windows itself.
        run(tools / "llvm-dlltool", "-m", WINDOWS[target], *(["-k"] if short else []), "-d", definition, "-l", libraries[-1])
    objects = compiled(clang, fixture, [f"--target={target}-pc-windows-msvc"], level, directory)
    exports = [f"/export:_{name}@{count * 4}" if short and removes else f"/export:{name}" for name, (_, removes, count) in functions.items()]
    image = directory / "image.dll"
    run(tools / "lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", *exports, f"/out:{image}", *objects, *libraries)
    return image


def build_linux(clang, fixture, target, level, functions, directory):
    objects = compiled(clang, fixture, [*LINUX[target], "-fPIC"], level, directory)
    image = directory / "image.so"
    # Nobody replaces these functions, so a jump goes straight to the next one.
    run(clang.parent / "ld.lld", "-shared", "-Bsymbolic", *objects, "-o", image)
    return image


def plain(name):
    """`takes3` for _takes3@12, takes3@plt, a function that the linker puts in front of it, and their identifiers."""
    return re.sub(r"^_*(?:ThumbV7PILongThunk_)?|(?:@|_)(?:plt|\d+)$", "", name)


def reports(tool, image, listed, project, edits=()):
    script = project.with_suffix(".txt")
    script.write_text("".join(f"{edit}\n" for edit in edits) + "".join(f"decompile {address}\n" for address in listed.values()), encoding="utf-8")
    texts = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, image, "--project", project, "--allow-edits", "--script", script))[1:]
    if len(texts) != len(listed):
        raise RuntimeError(f"{len(texts)} texts for {len(listed)} functions")
    return dict(zip(listed, texts))


def compare(function, text, exact, count, takes, rows, strict):
    """The problems of one text, and how many headers and calls in it are whole. `rows`: what the source passes to each callee."""
    header = HEADER.search(text)
    if not header:
        return [f"{function}: no header"], 0
    parameters = [part for part in header[1].split(",") if part.strip() != "void"]
    longer, problems = LONGER in text, []
    if len(parameters) > count or (len(parameters) < count and not longer) or (exact and (longer or len(parameters) < count)):
        problems.append(f"{function}: {len(parameters)} parameters{' and a remark' if longer else ''} instead of {count}")
    whole = int(len(parameters) == count and not longer)
    # A call names its arguments. Where they lie on the stack is of no use then.
    for name in re.findall(r"(?m)^ +(?:uintptr_t|uint\d+_t(?= in_e?r?sp;)) (\w+);$", text):
        if not re.search(rf"\b{name}\b", re.sub(rf"(?m)^ *(?:\w+ {name};$|{name} = )", "", text)):
            problems.append(f"{function}: nothing reads {name}")
    for match in CALL.finditer(text):
        callee, shown = plain(match[1]), arguments_at(text, match.end())
        if callee == "call":
            callee, shown = "pointer", shown[1:]
        if callee == "printf":
            continue
        if callee not in takes:
            problems.append(f"{function}: a call of {callee}")
            continue
        # Where an argument has never left its register, the remark about the parameters covers it.
        remark = MORE in text or (longer and not strict)
        if len(shown) > takes[callee] or (len(shown) < takes[callee] and not remark):
            problems.append(f"{function}: {callee} is shown with {len(shown)} arguments and has {takes[callee]}")
        whole += len(shown) == takes[callee]
        values = [int(value, 16) if re.fullmatch(r"0x[0-9a-f]+", value) else None for value in shown]
        if callee in rows and not any(all(None in pair or pair[0] == pair[1] for pair in zip(values, row)) for row in rows[callee]):
            problems.append(f"{function}: {callee} gets {shown}")
    return problems, whole


def check(arguments, functions, passed, system, target, level, directory):
    directory = directory / f"{system}-{target}-{level}"
    directory.mkdir(parents=True)
    windows, short = system == "Windows", (system, target) == ("Windows", "i686")
    image = (build_windows if windows else build_linux)(arguments.clang, arguments.fixture, target, level, functions, directory)
    wanted = {name: (kind == "EXACT" or (kind == "TAKEN" and short), count) for name, (kind, _, count) in functions.items() if windows or "copies" not in name}
    # The small functions of the linker lead straight to an import.
    stubs = {name: (short and name in TAKES and name != "takes2", count) for name, count in UNKNOWN.items()}
    listed = {}
    for line in run(arguments.tool, image, "functions").splitlines():
        if line.startswith("0x") and plain(line.split("\t")[1]) in {**wanted, **stubs}:
            listed[line.split("\t")[1]] = line.split("\t")[0]
    missing = sorted({*wanted, *stubs} - {plain(name) for name in listed})
    if missing:
        return [f"functions not found: {missing}"], 0, 0
    problems, counts = [], [0, 0]
    takes = {**OTHERS, **UNKNOWN, **{name: count for name, (_, count) in wanted.items()}}
    texts = reports(arguments.tool, image, listed, directory / "plain.mint")
    # A declaration belongs to the import. On Linux that is the entry of the linkage table.
    slots = {name: address for name, address in listed.items() if name.endswith("@plt")}
    if windows:
        slots = {name: slot for text in texts.values() for name, slot in re.findall(r"!([\w@]+) \(slot (0x[0-9a-f]+)\)", text) if plain(name) in UNKNOWN}
    declarations = [f"edit {slot} prototype {'@stdcall32 ' if short and plain(name) in TAKES else ''}uint32_t({', '.join(f'uint32_t p{n}' for n in range(UNKNOWN[plain(name)]))})"
                    for name, slot in slots.items()]
    if len(declarations) != len(UNKNOWN):
        problems.append(f"{len(declarations)} declarations for {len(UNKNOWN)} imports")
    declared = reports(arguments.tool, image, listed, directory / "declared.mint", declarations)
    for edited, version in enumerate((texts, declared)):
        for name, text in version.items():
            function = plain(name)
            if edited and not windows and function in stubs and name.endswith("@plt"):
                continue  # That is the declaration itself.
            exact, count = {**wanted, **stubs}[function]
            # Now it is known how many they take, except for a pointer and for unnamed arguments.
            exact = exact or bool(edited and function not in ("points3", "prints") and functions.get(function, ("",))[0] != "CALLER")
            caller = functions.get(function, ("",))[0] == "CALLER"
            found, whole = compare(function, text, exact, count, takes, passed if caller else {}, strict=caller and target == "i686")
            problems += [f"{'declared, ' if edited else ''}{problem}" for problem in found]
            counts[edited] += whole
            if arguments.keep:
                (directory / f"{name}{'-declared' if edited else ''}.c").write_text(text, encoding="utf-8")
    return problems, *counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only", help="for example Windows-i686-O2, or a part of it")
    parser.add_argument("--keep", type=Path)
    arguments = parser.parse_args()
    arguments.tool, arguments.fixture = arguments.tool.resolve(), arguments.fixture.resolve()
    functions, passed = source_functions(arguments.fixture), source_calls(arguments.fixture)
    jobs = [(system, target, level) for system, targets in (("Windows", WINDOWS), ("Linux", LINUX)) for target in targets for level in LEVELS
            if arguments.only is None or arguments.only in f"{system}-{target}-{level}"]
    with tempfile.TemporaryDirectory(prefix="mint-jumps-") as temporary, ThreadPoolExecutor(4) as pool:
        directory = arguments.keep or Path(temporary)
        found = list(pool.map(lambda job: check(arguments, functions, passed, *job, directory), jobs))
    count = 0
    for job, (problems, plain_count, declared_count) in zip(jobs, found):
        print(f"{' '.join(job)}: {plain_count} headers and calls are whole, {declared_count} with declared imports")
        for problem in problems[:12]:
            print(f"jump arguments: {' '.join(job)}: {problem}", file=sys.stderr)
        count += len(problems)
    print(f"{len(jobs)} images with {len(functions)} functions, {count} problems")
    return bool(count) or not jobs


if __name__ == "__main__":
    sys.exit(main())
