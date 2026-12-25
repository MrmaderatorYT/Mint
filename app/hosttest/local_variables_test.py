"""Locals keep their meaning under DWARF names, user names and user types (TYPE-01).

Every recovered body is compiled and compared with its source three times: with the names
that debug data proves, with a user name and type on every local, and after a reopen.
"""

import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sys
import tempfile

import semantic_differential_test as base

TOOL, COMPILER, CLANG, FIXTURE = sys.argv[1], sys.argv[2], sys.argv[3], Path(sys.argv[4])
WORDS = "uint32_t(uint32_t first, uint32_t second)"
FUNCTIONS = {
    **{name: (WORDS, "word") for name in ("plain_locals", "reused_slot", "overlapping", "escaping", "split_ranges", "spilled")},
    "structure": ("int32_t(int32_t first, int32_t second)", "word"),
    "fill_pair": ("void(uint32_t* pair, uint32_t seed)", "array"),
    "bump_local": ("void(uint32_t* place, uint32_t by)", "array"),
}
# What -O0 debug data proves, and what one name may not cover: elements of an array or a
# structure, and bytes that two variables share.
NAMED = {
    "plain_locals": {"total", "scaled"}, "reused_slot": {"result"}, "escaping": {"counter", "seen"},
    "split_ranges": {"value", "sum", "step"}, "structure": {"narrow"}, "spilled": set("abcdefgh"),
}
UNNAMED = {"left", "right", "view", "at"}
TARGETS = {"aarch64": "aarch64-linux-android28", "x86_64": "x86_64-linux-android28",
           "arm": "armv7a-linux-androideabi28", "i386": "i686-linux-android28", "riscv64": "riscv64-linux-android35"}


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"local variables: {label}\n{text}")


def session(binary, project, lines):
    path = project.with_suffix(".txt")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return base.run(TOOL, binary, "--project", project, "--script", path)


def reports(output, names):
    found = re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]
    check(len(found) == len(names), f"{len(found)} reports for {len(names)} functions")
    return dict(zip(names, found))


def locals_of(binary, project, entry):
    rows = [line.split("\t") for line in session(binary, project, [f"locals {entry}"]).splitlines()]
    return [row for row in rows if len(row) == 5 and row[0].startswith(("ssa:", "stack:"))]


def body(report, name):
    return report[report.index(f" {name}("):]


def compare(arch, stem, texts, directory, label):
    for name, (state, detail) in base.execute(COMPILER, FUNCTIONS, arch, stem, texts, directory).items():
        check(state == "ok", f"{stem} {name} {label}: {state}: {detail}", texts[name])


def build(triple, level, binary, *more):
    base.run(CLANG, f"--target={triple}", f"-{level}", "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fuse-ld=lld", "-Wl,-Bsymbolic", *more, FIXTURE, "-o", binary)
    return dict(line.split("\t")[1::-1] for line in base.run(TOOL, binary, "functions").splitlines() if line.startswith("0x"))


def stack_parameter(triple, level, directory):
    """Without a declaration, the name and the type a user gives to a stack argument are those of the parameter."""
    binary, project = directory / "undeclared.so", directory / "undeclared.mint"
    entry = build(triple, level, binary)["plain_locals"]
    place = next(row[0] for row in locals_of(binary, project, entry) if row[4] == "stack 4")
    text = session(binary, project, [f"local {entry} {place} given i32", f"decompile {entry}"])
    check(re.search(r"(?m)^\w+ plain_locals\(int32_t given, uint32_t \w+\) \{$", text), "a user name and type in the header", text)
    check("*const given" not in text, "and no second variable of that name", text)


def case(arch, triple, level, directory):
    """One architecture at one level; returns compared bodies, DWARF names and applied user names."""
    compared = named = edited = 0
    stem = f"{arch}-{level}"
    binary, project = directory / f"{stem}.so", directory / f"{stem}.mint"
    entry = build(triple, level, binary, "-g", f"-Wl,--image-base={base.IMAGE_BASE:#x}" if arch in base.ARCHES else "-Wl,-z,now")
    show = [f"decompile {entry[name]}" for name in FUNCTIONS]
    plain = reports(session(binary, project, [f"edit {entry[name]} prototype {FUNCTIONS[name][0]}" for name in FUNCTIONS] + show), FUNCTIONS)
    variables = {name: locals_of(binary, project, entry[name]) for name in FUNCTIONS}
    for name, rows in variables.items():
        names = {row[1] for row in rows if row[4].startswith("stack")}
        check(not names & UNNAMED, f"{stem} {name}: an element took the name of its object", str(names))
        if level == "O0":
            check(NAMED.get(name, set()) <= names, f"{stem} {name}: DWARF names {NAMED.get(name)} are applied", str(sorted(names)))
            for variable in NAMED.get(name, ()):
                check(re.search(rf"\b{variable}_* = ", body(plain[name], name)), f"{stem} {name}: {variable} is assigned", plain[name])
                named += 1
    if arch == "i386":
        stack_parameter(triple, level, directory)
    if arch not in base.ARCHES:
        return compared, named, edited
    compare(arch, stem, plain, directory, "with debug names")
    compared += len(plain)
    edits, wanted = [], {}
    for name, rows in variables.items():
        # Values at entry are parameters, named by the prototype, and the caller's registers.
        for index, row in enumerate(row for row in rows if ":entry-" not in row[0]):
            kind = {"1": "i8", "2": "i16", "4": "i32", "8": "i64"}.get(row[3], "") if index % 2 else ""
            edits.append(f"local {entry[name]} {row[0]} user_{index} {kind}".rstrip())
            wanted.setdefault(name, []).append(f"user_{index}")
    # Every edit is validated against its function, so a sanitizer build needs several short sessions.
    for start in range(0, len(edits), 200):
        session(binary, project, edits[start:start + 200])
    typed = reports(session(binary, project, show), FUNCTIONS)
    for name, text in typed.items():
        check("saved local edits do not match" not in text, f"{stem} {name}: every edit applies", text)
        used = [user for user in wanted.get(name, ()) if re.search(rf"\b{user}\b", text)]
        check(used, f"{stem} {name}: user names are visible", text)
        edited += len(used)
    compare(arch, stem, typed, directory, "with user names and types")
    again = reports(session(binary, project, show), FUNCTIONS)
    check(again == typed, f"{stem}: a reopened project shows the same bodies")
    compared += len(typed)
    return compared, named, edited


def main():
    with tempfile.TemporaryDirectory(prefix="mint-locals-") as temporary, ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        directory = Path(temporary)
        (directory / "original.c").write_text(FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
        cases = [(arch, triple, level) for arch, triple in TARGETS.items()
                 for level in (("O0", "O1", "O2") if arch in base.ARCHES else ("O0",))]
        rows = list(pool.map(lambda item: case(*item, directory), cases))
    compared, named, edited = (sum(column) for column in zip(*rows))
    print(f"{compared} bodies equal to the source, {named} DWARF names and {edited} user names applied")


main()
