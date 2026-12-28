"""BLK-102. Windows x64 Guard dispatch forwards the callback in RAX.

Compare the indirect calls with their C source. The linker gives the dispatch
slot an address in the load configuration. The DLLs are only read.
"""

import argparse
from pathlib import Path
import re
import tempfile

from jump_arguments_test import CALL, FLAGS, LEVELS, arguments_at, reports
from semantic_differential_test import run

# Callback, first argument and second argument, in source order.
EXPECTED = {
    "in_middle": [("a_rcx", "a_rdx", 1800)],
    "at_end": [("a_rcx", "a_rdx", 1900)],
    "from_object": [("*a_rcx", "a_rdx", 2000)],
    "twice": [("a_rcx", "a_r8", 2100), ("a_rdx", "a_r8", 2200)],
    "unguarded": [("variable", "a_rcx", 2300)],
}


def build(clang, fixture, level, kind, directory):
    image = directory / "image.dll"
    code, runtime = directory / "code.obj", directory / "runtime.obj"
    common = [clang, "--target=x86_64-pc-windows-msvc", *FLAGS, f"-{level}", "-c", fixture]
    run(*common, "-Xclang", "-cfguard", "-o", code)
    run(*common, "-DRUNTIME", f"-D{kind}", "-o", runtime)
    options = [] if kind == "NAMED" else ["/guard:cf"]
    run(clang.parent / "lld-link", "/nologo", "/dll", "/noentry", "/nodefaultlib", *options, f"/out:{image}", code, runtime)
    # Even the stripped DLL must have come from an instrumented object.
    obj = run(clang.parent / "llvm-objdump", "-dr", code)
    if "__guard_dispatch_icall_fptr" not in obj:
        raise AssertionError(f"{level}: missing dispatch reference in the object")
    return image


def calls(text):
    """Unwrap the simple saved parameters that clang uses at -O0."""
    values, found = {}, []
    for line in text.splitlines():
        line = re.sub(r"\((?:uint\d+_t|uintptr_t)\*?\)", "", line)
        match = CALL.search(line)
        if match:
            args = arguments_at(line, match.end())
            if match[1] != "call" or len(args) != 3:
                raise AssertionError(f"unexpected call: {line}")
            pointer, word, number = args
            found.append((values.get(pointer, pointer), values.get(word, word), int(number, 16)))
        elif assignment := re.fullmatch(r" +(\*?\w+) = (\*?\w+);", line):
            dest, source = assignment.groups()
            if source in values:
                values[dest] = values[source]
            elif source.startswith("*0x"):
                values[dest] = "variable"
            elif source.startswith("*"):
                values[dest] = "*" + values.get(source[1:], source[1:])
            else:
                values[dest] = source
    return found


def check(tool, image, level, kind):
    functions = {}
    for line in run(tool, image, "functions").splitlines():
        if line.startswith("0x"):
            address, name = line.split("\t")[:2]
            if name in EXPECTED:
                functions[name] = address
    if functions.keys() != EXPECTED.keys():
        raise AssertionError(f"missing functions: {EXPECTED.keys() - functions.keys()}")
    project = image.with_suffix(".mint")
    texts = reports(tool, image, functions, project)
    if texts != reports(tool, image, functions, project):
        raise AssertionError(f"{level} {kind}: different text on reopen")
    for name, text in texts.items():
        guarded = kind != "CHECK_ONLY" and name != "unguarded"
        if ("Control Flow Guard dispatch uses the callback in rax" in text) != guarded:
            raise AssertionError(f"{level} {kind} {name}: wrong identification of the dispatch\n{text}")
        if kind == "CHECK_ONLY" and name != "unguarded":
            # The same reference in GuardCFCheckFunctionPointer does not dispatch a callback.
            ir = run(tool, image, "ir", functions[name])
            if "callind rax" in ir or "branchind rax" in ir:
                raise AssertionError(f"{name}: a check was treated as a dispatch")
            continue
        shown = calls(text)
        if shown != EXPECTED[name] or "Indirect call target unproven" not in text:
            raise AssertionError(f"{level} {kind} {name}: expected {EXPECTED[name]}, got {shown}\n{text}")
        if name in ("at_end", "from_object"):
            result = re.search(r"(?m)^ +(\w+) = .*\)call\)\(", text)
            if not result or f"return {result[1]};" not in text:
                raise AssertionError(f"{name}: callback result missing\n{text}")
        if name == "in_middle" and not re.search(r"return .*_rax \+ 0x1;", text):
            raise AssertionError(f"{name}: missing addition behind the call\n{text}")

    if level == "O2" and kind != "CHECK_ONLY":
        # An ordinary argument edit rebuilds the memory map. It must keep the dispatch binding.
        entry = functions["in_middle"]
        listing = run(tool, image, "listing", entry)
        address = re.search(r"(?m)^(0x[0-9a-f]+)\tba 08 07 00 00 +mov edx, 0x708", listing)[1]
        edits = [f"edit {int(address, 16) + 1:#x} patch 09"]
        changed = reports(tool, image, functions, project, edits)
        if calls(changed["in_middle"]) != [("a_rcx", "a_rdx", 1801)] or changed != reports(tool, image, functions, project):
            raise AssertionError(f"{kind}: changed callback after editing or reopening the project")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mint-guard-") as temporary:
        for kind in ("READ_ONLY", "WRITABLE", "NAMED", "CHECK_ONLY"):
            for level in LEVELS:
                directory = Path(temporary) / f"{kind}-{level}"
                directory.mkdir()
                image = build(args.clang, args.fixture, level, kind, directory)
                check(args.tool, image, level, kind)
                print(f"{level} {kind}: {len(EXPECTED)} functions and reopen passed")


if __name__ == "__main__":
    main()
