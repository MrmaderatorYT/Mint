"""Functions that end with a call through a pointer (BLK-99).

An optimizing compiler makes a jump of such a call. The text has to show the call with its arguments and to hand its result
on. A jump to a place of the function itself is no call, and where nobody can tell the two apart the text says so. A library
that is linked without -Bsymbolic calls its own functions through the linkage table. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sys
import tempfile

from jump_arguments_test import CALL, HEADER, LEVELS, LINUX, LONGER, MORE, WINDOWS, arguments_at, plain, reports
from semantic_differential_test import run

FLAGS = ["-fno-builtin", "-ffreestanding", "-fno-stack-protector", "-w"]
IMPORTS = ("watch", "find")
# These stubs compute the address of their slot in more than one instruction (BLK-101).
SPLIT_SLOT = ("aarch64", "riscv32", "riscv64")
# What the pointer gets: a number where the source has one.
CALLS = {
    "by_parameter": [None, 1700], "last_parameter": [1800, None], "same_arguments": [None, None], "without_arguments": [],
    "by_variable": [None, 1900], "by_table": [None, 2000], "by_object": [None, 2100], "by_method": [None, None, 2200],
    "by_closure": [None, None], "by_constant": [None, None], "by_choice": [None, 2400], "by_result": [None, 2500],
    "by_frame": [None, 2600], "after_loop": [None, None], "on_two_ways": [None, None, 2700], "a_pointer": [None, 2800],
    "no_result": [None], "by_known": [None, 3000], "by_empty_table": [None, 3200], "in_a_case": [None, 3100],
}
KNOWN = {"plus": [None, 1330], "minus": [None, None], "times": [1340, None]}  # The functions of the image, as by_name calls them.
LABELS = ("by_label", "by_handed_label")
UNRESOLVED = "Unresolved indirect transfer"
# An optimizing compiler writes at least so many jumps. Three of them stay in their function. On 32-bit x86 a call can become
# one only where its arguments lie at their places already, and in position-independent code for Linux it never does.
JUMPS = {("Windows", "i686"): 5, ("Linux", "i686"): 3}
JUMP = re.compile(r"\t(?:jmp[lq]?\s+\*|br\s+x\d|bx\s+r\d|jr\s+(?!ra))")


def parameters(fixture):
    text = re.sub(r"(?s)#ifdef NEWER.*?#endif", "", fixture.read_text(encoding="utf-8"))
    return {name: inside.count(",") + 1 for name, inside in re.findall(r"(?m)^EXPORT [\w *]*?(\w+)\(([^)]*)\) \{", text)}


def build(arguments, system, target, level, whole, names, directory, version=()):
    """The image, and how many jumps through a register or a word in memory the compiler has written."""
    clang, tools = arguments.clang, arguments.clang.parent
    triple = [f"--target={target}-pc-windows-msvc"] if system == "Windows" else [*LINUX[target], "-fPIC"]
    objects = [directory / "code.o", directory / "data.o"]
    for path, more in zip(objects, (version, ["-DDATA"])):
        run(clang, *triple, *FLAGS, *more, f"-{level}", "-c", arguments.fixture, "-o", path)
    if system == "Windows":
        definition, library, image = directory / "other.def", directory / "other.lib", directory / "image.dll"
        definition.write_text("LIBRARY other.dll\nEXPORTS\n" + "".join(f" {name}\n" for name in IMPORTS), encoding="utf-8")
        run(tools / "llvm-dlltool", "-m", WINDOWS[target], *(["-k"] if target == "i686" else []), "-d", definition, "-l", library)
        run(tools / "lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", *[f"/export:{name}" for name in names], f"/out:{image}", *objects, library)
    else:
        image = directory / "image.so"
        run(tools / "ld.lld", "-shared", *(["-Bsymbolic"] if whole else []), *objects, "-o", image)
    return image, len(JUMP.findall(run(tools / "llvm-objdump", "-d", objects[0])))


def compare_versions(arguments, counts, target, directory):
    """The stubs of two versions belong together, although they and the words that they read have moved."""
    def version(label, *more):
        place = directory / f"versions-{target}-{label}"
        place.mkdir(parents=True)
        image = build(arguments, "Linux", target, "O2", False, counts, place, more)[0]
        lines = [line.split("\t") for line in run(arguments.tool, image, "functions").splitlines() if line.startswith("0x")]
        return image, {line[1]: line[0] for line in lines}

    original, old = version("old")
    newer, new = version("new", "-DNEWER")

    def matches(other, edits=""):
        script = other.parent / "compare.txt"
        script.write_text(f"{edits}compare-open {other}\n", encoding="utf-8")
        options = ["--project", original.with_suffix(".mint"), "--allow-edits"] if edits else []
        report = run(arguments.tool, original, *options, "--script", script)
        return dict(re.findall(r"(?m)^(0x[0-9a-f]+) -> (0x[0-9a-f]+) \[(?:exact|normalized)\]", report))

    same = matches(newer)
    stubs = [name for name in old if name.endswith("@plt")]
    found = [f"{name} is not the same stub in both versions" for name in stubs if name not in new or same.get(old[name]) != new[name]]
    if set(stubs) != {f"{name}@plt" for name in ("plus", "times", *IMPORTS)} or not any(old[name] != new.get(name) for name in stubs):
        return [*found, f"expected four stubs that move between versions, found {stubs}"]
    if target not in SPLIT_SLOT:
        return found

    # Same instructions, another binding. No candidate by body alone.
    other, renamed = version("renamed", "-Dwatch=other")
    if renamed.get("other@plt") != old["watch@plt"]:
        found.append("the replacement import has moved")
    elif old["watch@plt"] in matches(other):
        found.append("the replacement import still matches")

    # Change one low bit of the address in a stub (the ADD alone on AArch64)
    # and in a regular function with a similar address calculation.
    def change(address, mnemonic):
        listing = run(arguments.tool, original, "listing", address)
        match = re.search(rf"(?m)^(0x[0-9a-f]+)\t((?:[0-9a-f]{{2}} ){{4}}) +{mnemonic} ", listing)
        if not match:
            raise RuntimeError(f"{target} has no {mnemonic} at {address}")
        at, code = match.groups()
        word = int.from_bytes(bytes.fromhex(code), "little") ^ (1 << (10 if target == "aarch64" else 20))
        return f"edit {at} patch {word.to_bytes(4, 'little').hex(' ')}\n"

    load = {"aarch64": "ldr", "riscv32": "lw", "riscv64": "ld"}[target]
    edits = change(old["plus@plt"], "add" if target == "aarch64" else load) + change(old["by_variable"], load)
    edited = matches(original, edits)
    if old["plus@plt"] in edited or old["by_variable"] in edited or edited.get(old["times@plt"]) != old["times@plt"]:
        found.append("the two changed instructions must matter, and the next stub must still match")
    return found


def problems_of_call(shown, wanted, remark):
    if len(shown) > len(wanted) or (len(shown) < len(wanted) and not remark):
        return [f"{len(shown)} arguments of {len(wanted)}{'' if len(shown) > len(wanted) else ' without a remark'}: {shown}"]
    # Longer numbers are addresses.
    numbers = [int(value, 16) if re.fullmatch(r"0x[0-9a-f]{1,4}", value) else None for value in shown]
    return [f"argument {place} is {text} instead of {want}" for place, (text, number, want) in enumerate(zip(shown, numbers, wanted)) if number != want]


def compare(name, text, count):
    """The problems in the text of one function with `count` parameters."""
    function, header = plain(name), HEADER.search(text)
    if not header:
        return ["no header"]
    calls = [(plain(match[1]), arguments_at(text, match.end())) for match in CALL.finditer(text)]
    pointers = [shown[1:] for callee, shown in calls if callee == "call"]
    named = [(callee, shown) for callee, shown in calls if callee in KNOWN]
    own = [part for part in header[1].split(",") if part.strip() != "void"]
    longer, found = LONGER in text, []
    if len(own) > count or (len(own) < count and not longer):
        found.append(f"{len(own)} parameters instead of {count}")
    if name.endswith("@plt"):
        if f"The loader binds this stub to {function}. Another library can replace that function." not in text:
            found.append("does not say who fills the stub")
        if len(own) != count or named != [(function, [part.split()[-1] for part in own])] or pointers or UNRESOLVED in text:
            found.append(f"shows {calls} behind {header[1]}")
        return found
    if function in KNOWN:
        return found + [f"a call: {call}" for call in calls]
    if function == "by_name":
        if [callee for callee, _ in named] != ["plus", "times"]:
            found.append(f"calls {named}")
        return found + [f"{callee}: {problem}" for callee, shown in named for problem in problems_of_call(shown, KNOWN[callee], False)]
    if function in LABELS:
        return found + ["a jump inside of the function is shown as a call"] * bool(pointers or named)
    if UNRESOLVED in text:
        # As long as such a table is empty nothing says what it holds.
        return found if function == "by_empty_table" and not pointers else [*found, "an unresolved transfer"]
    # On Windows the constant structure says which function it is.
    if function in ("by_known", "by_constant"):
        pointers += [shown for _, shown in named]
    if not pointers:
        found.append("no call through a pointer")
    for shown in pointers:
        found += problems_of_call(shown, CALLS[function], longer or MORE in text)
    # The value that the call gives is what the function returns. The cases of a switch can have a common end.
    values = re.findall(r"(?m)^ +(\w+) = \(\(\w+\(\*\)\([^()]*\)\)(?:call|plus|minus|times)\)\(", text)
    if function != "no_result" and not any(re.search(rf"\breturn (?:\(\w+\))?{value};" if function != "in_a_case" else rf"= (?:\(\w+\))?{value};|return {value};", text) for value in values):
        found.append("does not hand the result on")
    if function == "in_a_case" and "/* proven table indices */" not in text and re.search(r"(?m)^ +switch \(", text):
        found.append("the cases beside the call are not proven")
    return found


def check(arguments, counts, system, target, level, whole, directory):
    directory = directory / f"{system}-{target}-{level}{'' if whole else '-replaceable'}"
    directory.mkdir(parents=True)
    image, jumps = build(arguments, system, target, level, whole, counts, directory)
    listed = {}
    for line in run(arguments.tool, image, "functions").splitlines():
        if line.startswith("0x") and plain(line.split("\t")[1]) in counts:
            listed[line.split("\t")[1]] = line.split("\t")[0]
    found = [f"functions not found: {missing}"] if (missing := sorted(set(counts) - set(listed))) else []
    stubs = [name for name in listed if name.endswith("@plt")]
    if bool(stubs) != (not whole):
        found.append(f"stubs: {stubs}")
    if level != "O0" and jumps < JUMPS.get((system, target), 17):
        found.append(f"the compiler has written {jumps} jumps")
    project = directory / "image.mint"
    texts = reports(arguments.tool, image, listed, project)
    for name, text in texts.items():
        found += [f"{name}: {problem}" for problem in compare(name, text, counts[plain(name)])]
        if arguments.keep:
            (directory / f"{name}.c").write_text(text, encoding="utf-8")
    again = reports(arguments.tool, image, listed, project)
    return found + [f"{name}: the opened project shows another text" for name in texts if texts[name] != again[name]], jumps, len(stubs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only", help="for example Linux-arm-O2, or a part of it")
    parser.add_argument("--keep", type=Path)
    arguments = parser.parse_args()
    arguments.tool, arguments.fixture = arguments.tool.resolve(), arguments.fixture.resolve()
    counts = parameters(arguments.fixture)
    if set(counts) != {*CALLS, *KNOWN, *LABELS, "by_name"}:
        raise RuntimeError("the functions of the fixture have changed")
    kinds = [("Windows", target, True) for target in WINDOWS] + [("Linux", target, whole) for target in LINUX for whole in (True, False)]
    jobs = [(system, target, level, whole) for system, target, whole in kinds for level in LEVELS
            if arguments.only is None or arguments.only in f"{system}-{target}-{level}"]
    with tempfile.TemporaryDirectory(prefix="mint-pointers-") as temporary, ThreadPoolExecutor(4) as pool:
        directory = arguments.keep or Path(temporary)
        results = list(pool.map(lambda job: check(arguments, counts, *job, directory), jobs))
        versions = [target for target in LINUX if arguments.only is None or arguments.only in f"Linux-{target}-versions"]
        moved = list(pool.map(lambda target: compare_versions(arguments, counts, target, directory), versions))
    count = 0
    for target, problems in zip(versions, moved):
        for problem in problems:
            print(f"pointer exits: two versions for {target}: {problem}", file=sys.stderr)
        count += len(problems)
    for (system, target, level, whole), (problems, jumps, stubs) in zip(jobs, results):
        name = f"{system} {target} {level}{'' if whole else ', replaceable'}"
        print(f"{name}: {jumps} jumps, {stubs} stubs")
        for problem in problems[:12]:
            print(f"pointer exits: {name}: {problem}", file=sys.stderr)
        count += len(problems)
    print(f"{len(jobs)} images with {len(counts)} functions, {len(versions)} comparisons of versions, {count} problems")
    return bool(count) or not jobs + versions


if __name__ == "__main__":
    sys.exit(main())
