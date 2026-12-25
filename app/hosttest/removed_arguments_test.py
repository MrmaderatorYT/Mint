"""Callees of 32-bit x86 that take their arguments off the stack, as the functions of Windows do (BLK-10).

A call does not say whether its callee does that. Mostly the code around it does, and a declaration always does. A call
has to show the arguments that its callee takes, or none when nothing proves their number. The text has to say so where
that changes what the function reads from its stack. The recovered functions whose calls show everything run next to the
source of the fixture, once as they are and once with declared imports. The images themselves are only read.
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
# Bytes that each import takes, and its declaration. The caller cleans up behind those with None.
IMPORTS = {
    "take0": (0, "@stdcall32 uint32_t()"), "take4": (4, "@stdcall32 uint32_t(uint32_t a)"),
    "take12": (12, "@stdcall32 uint32_t(uint32_t a, uint32_t b, uint32_t c)"),
    "take8": (8, "@stdcall32 uint32_t(uint32_t a, uint32_t b)"),
    # Two arguments are in registers, and the text shows those of the stack. No declaration has this convention.
    "fast12": (4, None),
    "odd8": (8, "@stdcall32 uint32_t(uint32_t a, uint32_t b)"),
    "take20": (20, "@stdcall32 uint32_t(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e)"),
    "read8": (8, "@stdcall32 uint32_t(void* to, uint32_t size)"), "wide16": (16, "@stdcall32 uint32_t(uint64_t a, uint64_t b)"),
    "keep1": (None, "@cdecl32 uint32_t(uint32_t a)"), "keep2": (None, "@cdecl32 uint32_t(uint32_t a, uint32_t b)"),
    "keepv": (None, "@cdecl32 uint32_t(const char* format, ...)"),
}
# Bytes for the calls through a pointer, in the order of the source.
POINTERS = {"through": [8], "through_kept": [None], "through_two": [8, None], "method": [8, 4]}
OWN = {"own": 8, "ignores": 12}
ONE_WORD = "odd_one"  # Calls odd8 with one argument, and its callee would take two.
UNKNOWN = "Nothing shows how many bytes this callee takes off the stack"
MORE = "A call can have more arguments than are shown"
CALL = re.compile(r"\(\(\w+\(\*\)\([^()]*\)\)(\w+)\)\(")
KNOWN = {False: 26, True: 25}  # Calls that show the arguments which the callee takes, of 32, and of 29 with names that tell them.
JOBS = [(level, frame, False) for level in ("O0", "O1", "O2", "Os") for frame in (False, True)] + [("O0", True, True), ("O2", False, True)]
VALUES = [(0, 0), (1, 2), (2, 1), (3, 0xffffffff), (7, 0x80000000), (0x12345678, 9), (0xfffffff5, 0x7fffffff), (14, 14)]


def build(clang, fixture, level, frame, decorated, directory):
    definition, library, image = directory / "dep.def", directory / "dep.lib", directory / "image.dll"
    # The names in the import library carry the decoration of the code. The import table of most images does not.
    names = ["@fast12@12" if name == "fast12" else name if taken is None else f"{name}@{taken}" for name, (taken, _) in IMPORTS.items()]
    definition.write_text("LIBRARY dep.dll\nEXPORTS\n" + "".join(f" {name}\n" for name in names), encoding="utf-8")
    run(clang.parent / "llvm-dlltool", "-m", "i386", *([] if decorated else ["-k"]), "-d", definition, "-l", library)
    run(clang, "--target=i686-pc-windows-msvc", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,/noentry", f"-{level}", *(["-fno-omit-frame-pointer"] if frame else []),
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe", "-w", fixture, library, "-o", image)
    return image


def undecorated(name):
    """`take8` for take8@8 and for the identifier take8_8."""
    plain = re.sub(r"[@_]\d+$", "", name).lstrip("@_")
    return plain if plain in IMPORTS else name


def reports(tool, image, listed, directory, edits=()):
    script = directory / f"script{len(edits)}.txt"
    script.write_text("".join(f"{edit}\n" for edit in edits) + "".join(f"decompile {address}\n" for address, _ in listed.values()), encoding="utf-8")
    texts = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, image, "--project", directory / f"project{len(edits)}.mint", "--script", script))[1:]
    if len(texts) != len(listed):
        raise RuntimeError(f"{len(texts)} texts for {len(listed)} functions")
    return dict(zip(listed, texts))


def argument_count(text, at):
    """The arguments of the call whose list starts at `at`, right behind its parenthesis."""
    depth, commas, end = 0, 0, at
    while depth >= 0:
        depth += {"(": 1, ")": -1}.get(text[end], 0)
        commas += text[end] == "," and depth == 0
        end += 1
    return commas + (end - at > 1)


def shown(name, text, identifiers):
    """Every call in a text: the callee, the words that it takes or None, and the number of arguments that are shown."""
    pointers = iter(POINTERS.get(name, ()))
    for match in CALL.finditer(text):
        callee, count = match.group(1), argument_count(text, match.end())
        if callee == "call":
            taken = next(pointers, None)
            count -= 1  # The target.
        else:
            callee = identifiers.get(callee, undecorated(callee))
            taken = 4 if name == ONE_WORD else OWN.get(callee, IMPORTS.get(callee, (None,))[0])
        yield callee, None if taken is None else taken // 4, count


def program(texts, listed, declared):
    """C that runs the recovered functions on a stack below 4 GiB. `call` gets the calls through a pointer."""
    units, rows = [], []
    for index, (name, text) in enumerate(texts.items()):
        # One of them calls another one, so each needs a frame of its own.
        text = text.replace("    uint32_t in_esp;\n", f"    uint32_t in_esp = {0x50000800 + 0x800 * index:#x};\n")
        text = re.sub(r"(?m)^    uint32_t (in_e\w\w);$", r"    uint32_t \1 = 0x5a5a;", text)
        for other, (_, identifier) in listed.items():
            text = re.sub(rf"\b{identifier}\b(?! *=)", f"text_{other}", text)
        text = CALL.sub(lambda match: match.group(0).replace(match.group(1), undecorated(match.group(1))), text)
        units.append(text)
        value = {"through": f"text_{name}(1, b)", "method": f"(object[0] = 0x5000f010, object[1] = a, object[4] = 2, object[5] = 3, text_{name}(0x5000f000, b))",
                 "calls_ignores": f"text_{name}(a, b)", "ignores": f"text_{name}(a, b, 7)"}.get(name, f"text_{name}(a, b)")
        rows.append(f'    printf("{name} %x %x %x\\n", a, b, (unsigned)({value}));\n')
    wide = "uint64_t a, uint64_t b) { return wide16(a, b); }" if declared else \
           "uint32_t a, uint32_t b, uint32_t c, uint32_t d) { return wide16((uint64_t)b << 32 | a, (uint64_t)d << 32 | c); }"
    # A call through a cast needs functions that get addresses in 32 bits.
    helpers = ("static uint32_t low_read8(uint32_t to, uint32_t size) { return read8((char *)(uintptr_t)to, size); }\n"
               "static uint32_t pointer_read8(void *to, uint32_t size) { return read8((char *)to, size); }\n"
               f"static uint32_t words_wide16({wide}\n"
               "static uint32_t call(uintptr_t target, uint32_t a, uint32_t b) {\n    uint32_t *o = (uint32_t *)(uintptr_t)a;\n"
               "    return target == 1 ? take8(a, b) : target == 2 ? (o[1] += b) : (o[1] = 0);\n}\n"
               f"#define read8 {'pointer' if declared else 'low'}_read8\n#define wide16 words_wide16\n")
    prototypes = "".join(re.search(rf"(?m)^(\w+ text_{name}\([^)]*\)) \{{$", unit).group(1) + ";\n" for name, unit in zip(texts, units))
    main = ("int main(void) {\n  uint32_t *object = (uint32_t *)0x5000f000;\n"
            "  if (mmap((void *)0x50000000, 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) != (void *)0x50000000) { perror(\"mmap\"); return 1; }\n"
            f"  static const unsigned values[][2] = {{{', '.join(f'{{{a}u, {b}u}}' for a, b in VALUES)}}};\n"
            "  for (unsigned n = 0; n < sizeof values / sizeof *values; ++n) {\n    const unsigned a = values[n][0], b = values[n][1];\n" + "".join(rows) + "  }\n  return 0;\n}\n")
    return ("#include <stdint.h>\n#include <stdio.h>\n#include <sys/mman.h>\n#include \"mint_pseudo_c.h\"\n#include \"imports.h\"\n" + helpers + prototypes + "\n".join(units) + main)


def expected(compiler, fixture, directory):
    """The results of the source itself."""
    calls = {"through": "through(take8, b)", "through_kept": "through_kept(keep2, b)", "through_two": "through_two(take8, keep1, b)",
             "method": "(o.value = a, method(&o, b))", "ignores": "ignores(a, b, 7)"}
    names = re.findall(r"(?m)^EXPORT u32 (?:STD )?(\w+)\(", fixture.read_text(encoding="utf-8"))
    rows = "".join(f'    printf("{name} %x %x %x\\n", a, b, {calls.get(name, f"{name}(a, b)")});\n' for name in names)
    source = directory / "source.c"
    source.write_text(f'#define HOST 1\n#include <stdio.h>\n#include "{fixture}"\nint main(void) {{\n'
                      "  struct Table table = {added, dropped}; struct Object o = {&table, 0};\n"
                      f"  static const unsigned values[][2] = {{{', '.join(f'{{{a}u, {b}u}}' for a, b in VALUES)}}};\n"
                      "  for (unsigned n = 0; n < sizeof values / sizeof *values; ++n) {\n    const unsigned a = values[n][0], b = values[n][1];\n" + rows + "  }\n  return 0;\n}\n", encoding="utf-8")
    run(compiler, "-O1", "-w", "-fwrapv", "-fsigned-char", source, "-o", source.with_suffix(""))
    results = {}
    for line in run(source.with_suffix("")).splitlines():
        results.setdefault(line.split()[0], []).append(line)
    return results


def check(arguments, native, results, level, frame, decorated, directory):
    directory = directory / f"{level}{'-frame' if frame else ''}{'-names' if decorated else ''}"
    directory.mkdir()
    image = build(arguments.clang, arguments.fixture, level, frame, decorated, directory)
    listed = {}
    for line in run(arguments.tool, image, "functions").splitlines():
        if line.startswith("0x"):
            address, name = line.split("\t")[:2]
            listed[re.sub(r"^_|@\d+$", "", name)] = (address, re.sub(r"\W", "_", name))
    problems = [f"functions found: {sorted(set(results) ^ set(listed))}"] if set(results) != set(listed) else []
    identifiers = {identifier: name for name, (_, identifier) in listed.items()}
    plain = reports(arguments.tool, image, listed, directory)
    slots = {undecorated(name): slot for text in plain.values() for name, slot in re.findall(r"dep\.dll!([\w@]+) \(slot (0x[0-9a-f]+)\)", text)}
    declared = reports(arguments.tool, image, listed, directory, [f"edit {slots[name]} prototype {declaration}" for name, (_, declaration) in IMPORTS.items() if declaration and name in slots])
    counts, ran = {"known": 0, "open": 0, "reported": 0}, []
    for texts, edited in ((plain, False), (declared, True)):
        whole = {}
        for name, text in texts.items():
            calls = list(shown(name, text, identifiers))
            for callee, taken, count in calls:
                if callee == "odd8" and decorated:
                    continue
                if name == "odd_unproven" and count != 0 and not edited:
                    problems.append(f"{name}: {count} arguments, although two callers of odd8 disagree")
                wanted = taken or 0
                if edited and callee in IMPORTS and callee != "fast12":
                    inside = IMPORTS[callee][1].split("(")[1].rstrip(")")
                    wanted = inside.count(",") + bool(inside)
                    # The format lies on the stack, so the text does not know how many arguments follow it.
                    if callee == "keepv" and count == 1 and MORE in text:
                        continue
                right = count == wanted
                # Without a proof no argument is shown.
                unknown = count == 0 and taken is not None and (callee in ("call", "fast12") or not edited)
                if not right and not unknown:
                    problems.append(f"{name}{', declared' if edited else ''}: {callee} is shown with {count} arguments and has {wanted}")
                if not edited and taken:
                    counts["known" if right else "open"] += 1
            counts["reported"] += UNKNOWN in text
            # With the declarations every place on the stack is right. So it has to be the same one without them.
            places = [re.findall(r"(?m)^ *\*(mint_stack_\w+) = ", version) for version in (text, declared[name])]
            if places[0] != places[1] and UNKNOWN not in text and name != ONE_WORD:
                problems.append(f"{name}: writes to {places[0]}, with declared imports to {places[1]}")
            # The text runs when every call shows what the callee reads.
            if MORE not in text and name != ONE_WORD and all(callee != "fast12" and (count != 0 or callee == "take0") for callee, _, count in calls):
                whole[name] = text
        whole = {name: text for name, text in whole.items() if all(callee in whole for callee, _, _ in shown(name, text, identifiers) if callee in OWN)}
        ran.append(sorted(whole))
        if native:
            source = directory / f"text{int(edited)}.c"
            source.write_text(program(whole, listed, edited), encoding="utf-8")
            try:
                run(*native, "-O1", "-w", "-fwrapv", "-fsigned-char", *LOW, "-I", SUPPORT, "-I", directory.parent, source, "-o", source.with_suffix(""))
                lines = run(source.with_suffix("")).splitlines()
            except RuntimeError as error:
                problems.append(f"the recovered text{', declared' if edited else ''}: {error}")
                continue
            for name in whole:
                mine = [line for line in lines if line.split()[0] == name]
                if mine != results[name]:
                    wrong = next((f"{a!r}, expected {b!r}" for a, b in zip(mine, results[name]) if a != b), "missing results")
                    problems.append(f"{name}{', declared' if edited else ''}: {wrong}\n{texts[name][:3000]}")
    if counts["known"] < KNOWN[decorated]:
        problems.append(f"{counts['known']} calls show the arguments that the callee takes, expected {KNOWN[decorated]}")
    return f"{level}{' with a frame pointer' if frame else ''}{' and decorated imports' if decorated else ''}", counts, ran, problems


def check_structures(arguments, level, directory):
    """On Linux a callee takes the address of the structure that it returns. Its own code says so, or a declaration."""
    directory = directory / f"linux-{level}"
    directory.mkdir()
    image = directory / "image.so"
    run(arguments.clang, "--target=i686-linux-android21", "-shared", "-fPIC", "-nostdlib", "-fuse-ld=lld", f"-{level}", "-fno-builtin", "-w", arguments.fixture, "-o", image)
    problems = []
    unknown = (0, 0x7ffffffc)
    wanted = {"uses_make": [("?", *unknown), ("?", *unknown)], "uses_own": [("own", 4, 4), ("?", *unknown)],
              "uses_both": [("own", 4, 4), ("?", *unknown), ("?", *unknown), ("?", *unknown)]}
    calls = {name: [] for name in wanted}
    for line in run(arguments.calls, image).splitlines():
        caller, callee, least, most = line.split("\t")
        if caller in calls:
            calls[caller].append((callee, int(least), int(most)))
    if calls != wanted:
        problems.append(f"what is known about the callees: {calls}")
    entries = {line.split("\t")[1]: line.split("\t")[0] for line in run(arguments.tool, image, "functions").splitlines() if line.startswith("0x")}
    listed = {name: (entries[name], name) for name in wanted}
    texts = reports(arguments.tool, image, listed, directory)
    declared = reports(arguments.tool, image, listed, directory,
                       ["type three=struct{a:u32@0;b:u32@4;c:u32@8}", f"edit {entries['make@plt']} prototype three(uint32_t a, uint32_t b)"])
    for name, text in texts.items():
        places = [re.findall(r"\*(mint_stack_\w+)", version[version.index("{"):]) for version in (text, declared[name])]
        if places[0] != places[1]:
            problems.append(f"{name}: uses {places[0]}, with a declared result {places[1]}\n{declared[name][:3000]}")
        if name != "uses_own" and text == declared[name]:
            problems.append(f"{name}: the declaration changes nothing")
    return f"Linux {level}", problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("calls", type=Path)
    parser.add_argument("compiler")
    parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--only")
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--verbose", action="store_true")
    arguments = parser.parse_args()
    arguments.tool, arguments.fixture = arguments.tool.resolve(), arguments.fixture.resolve()
    native = native_command(arguments.compiler)
    with tempfile.TemporaryDirectory(prefix="mint-removed-") as temporary, ThreadPoolExecutor(4) as pool:
        directory = arguments.keep or Path(temporary)
        results = expected(arguments.compiler, arguments.fixture, directory)
        host = arguments.fixture.read_text(encoding="utf-8")
        # The imports alone, for the recovered text.
        (directory / "imports.h").write_text("#include <stdint.h>\ntypedef unsigned u32;\ntypedef unsigned long long u64;\n#define IMPORT static\n" +
                                             host[host.rindex("#ifdef HOST") + len("#ifdef HOST"):host.index("static u32 added")], encoding="utf-8")
        jobs = [job for job in JOBS if arguments.only in (None, job[0])]
        structures = [pool.submit(check_structures, arguments, level, directory) for level in ("O0", "O1", "O2") if arguments.only in (None, level)]
        found = list(pool.map(lambda job: check(arguments, native, results, *job, directory), jobs))
        problems = [f"{label}: {problem}" for label, _, _, messages in found for problem in messages]
        problems += [f"{label}: {problem}" for job in structures for label, messages in [job.result()] for problem in messages]
    for label, counts, ran, _ in found:
        print(f"{label}: {counts['known']} calls with their arguments, {counts['open']} without, {counts['reported']} texts say that the stack is not known; "
              f"{len(ran[0])} functions run, {len(ran[1])} with declared imports")
        if arguments.verbose:
            print(f"   {', '.join(ran[0])}\n   declared: {', '.join(ran[1])}")
    for problem in problems[:20]:
        print(f"removed arguments: {problem}", file=sys.stderr)
    print(f"{len(found)} images for Windows, {len(structures)} for Linux, {len(problems)} problems{'' if native else '; nothing was executed'}")
    return bool(problems) or not found


if __name__ == "__main__":
    sys.exit(main())
