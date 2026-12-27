"""Names that release 0.9 saved for variables stand on the same variables (BLK-17).

fixtures/release09 holds small libraries and the projects that the mint_headless of release 0.9 wrote
for them: names.cpp for six targets, labels.c, an interpreter whose steps 0.9 took for functions, for
two, moved.s, where the linker put an instruction elsewhere, so that 0.9 ended the function there, and
loops.c, whose functions begin with a loop, for two. Every name in them says where 0.9 saw the variable:

    i16d0_trunc_4_3   the result of `trunc` at 0x16d0, 4 bytes wide
    i174c_r108_1_1c   the register at offset 0x108, written by the instruction at 0x174c
    c170c_r40_8_2b    a register that the call at 0x170c changes
    j17d0_r0_8_0      a register where several ways meet, at 0x17d0
    e_r98_8_2         a register on entry
    s_m10_8           a stack slot, 0x10 bytes below the stack pointer on entry

The last number of the first five only keeps the names apart. `gone` was given before a patch of its
function, all other names of that function after it.
"""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import mint_merge

TOOL, FIXTURES = sys.argv[1], Path(sys.argv[2])
OLD = re.compile(r"ssa:[0-9a-f]{9,16}:[0-9a-f]+|stack:[0-9a-f]{9,16}:[mp][0-9a-f]+:[0-9a-f]+")
NEW = re.compile(r"ssa:[0-9a-f]{1,8}:(at|after|join|entry)([0-9a-f]*)-([a-z0-9_.]+)-([0-9a-f]+)(?:-\d+of\d+)?")
SLOT = re.compile(r"stack:[0-9a-f]{1,8}:([mp])([0-9a-f]+):([0-9a-f]+)")
# How many names each project holds and how many of them must be found again; an instruction with a
# constant and the same one with another constant; the headers given to functions that 0.9 began too
# late, with the present start.
COLLECTED = "uint32_t collected(uint32_t* from, uint32_t count) {"
CASES = {
    "aarch64": (153, 146, 0x16D0, "1f0c0071", "1f080071", {0x193C: COLLECTED}),
    "x86_64": (147, 138, 0x16C0, "83ff03", "83ff02", {}),
    "x86_32": (319, 267, 0x1580, "83f903", "83f902", {0x1870: COLLECTED, 0x17C0: "uint64_t gather(uint8_t* text, uint32_t size) {"}),
    "arm": (115, 87, 0x13D8, "030050e3", "020050e3", {}),
    "thumb": (131, 113, 0x13DE, "0328", "0228", {}),
    "riscv64": (102, 102, 0x16FC, "1506", "1906", {}),
    "labels-aarch64": (124, 109, 0x13E8, "1f0c0071", "1f080071", {}),
    "labels-x86_64": (122, 96, 0x13E0, "83ff03", "83ff02", {}),
    # One of these names was given to what a call leaves in x1. The called function leaves x1 alone (BLK-89).
    "moved-aarch64": (22, 21, 0x2018, "203d4092", "20394092", {}),
    "loops-aarch64": (47, 47, 0x1298, "1f250071", "1f210071", {}),
    "loops-x86_64": (130, 127, 0x12A6, "83f809", "83f808", {}),
}


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"names of 0.9: {label}\n{text}")


def run(binary, project, *lines):
    path = project.with_suffix(".txt")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = subprocess.run([TOOL, str(binary), "--project", str(project), "--script", str(path)], capture_output=True, text=True, timeout=300)
    check(result.returncode == 0, f"{binary.name} {lines[0]} fails", result.stderr[-2000:])
    return result.stdout


def functions(binary, project):
    rows = [line.split("\t") for line in run(binary, project, "functions").splitlines() if line.startswith("0x")]
    return {int(row[0], 16): row[1] for row in rows if "@plt" not in row[1]}


def variables(binary, project, entries):
    """The rows of `locals` for each function: identity, name, type, bytes, storage or `stale`."""
    parts = run(binary, project, *(f"locals {entry:#x}" for entry in entries)).split("identity\tname\t")[1:]
    check(len(parts) == len(entries), f"{binary.name}: {len(parts)} lists for {len(entries)} functions")
    return {entry: [line.split("\t") for line in part.splitlines()[1:] if line.startswith(("ssa:", "stack:"))]
            for entry, part in zip(entries, parts)}


def named(rows):
    """What the user named, by function: name -> identity."""
    mark = re.compile(r"(?:[cij][0-9a-f]+|e)_\w+_[0-9a-f]+_[0-9a-f]+|s_[mp][0-9a-f]+_[0-9a-f]+|gone")
    return {entry: {row[1]: row[0] for row in part if mark.fullmatch(row[1]) and not row[4].startswith("stale")} for entry, part in rows.items()}


def on_its_variable(name, identity):
    """Compares the place in the name with the place in the present identity; returns the shift of a slot."""
    if name.startswith("s_"):
        was, now = re.fullmatch(r"s_([mp])([0-9a-f]+)_([0-9a-f]+)", name), SLOT.fullmatch(identity)
        if not now or was.group(3) != now.group(3):
            return None
        offset = lambda match: int(match.group(2), 16) * (-1 if match.group(1) == "m" else 1)
        return offset(now) - offset(was)
    now = NEW.fullmatch(identity)
    kind, where, what, size = re.fullmatch(r"([ceij])([0-9a-f]*)_(\w+)_([0-9]+)_[0-9a-f]+", name).groups()
    if not now or now.group(1) != {"c": "after", "e": "entry", "i": "at", "j": "join"}[kind] or now.group(2) != where or int(now.group(4), 16) != int(size):
        return None
    place = now.group(3)
    register = what[1:] if re.fullmatch(r"r[0-9a-f]+", what) else None
    # `t` and an offset is a temporary that the instruction moves to this register.
    right = place in (register, f"t{register}") if register is not None else place == what or re.fullmatch(r"t[0-9a-f]+", place)
    return 0 if right else None


def report(text):
    """The first lines of the report: names in the project, carried over, not found by function."""
    match = re.search(r"(?m)^names: (\d+) variable names? saved by Mint 0\.9(?:, (\d+) carried over)?"
                      r"(?:, (\d+) kept in the project but not shown, because the variable was not found again: (.*))?$", text)
    if not match:
        return 0, 0, {}
    lost = {int(entry, 16): int(count) for entry, count in re.findall(r"(0x[0-9a-f]+) \((\d+)\)", match.group(4) or "")}
    count, carried = int(match.group(1)), int(match.group(2) or 0)
    check(int(match.group(3) or 0) == sum(lost.values()) == count - carried, "the report adds up", text)
    return count, carried, lost


def saved(project):
    """The records of the project file: function -> name -> identity."""
    records = mint_merge.read_program(project)
    return {address: {line.split("\t")[1]: line.split("\t")[0] for line in value.splitlines()[1:]}
            for (address, kind), value in records.items() if kind == "locals"}


def case(name, directory):
    total, least, constant, before_patch, patch, late = CASES[name]
    binary, project = directory / f"{name}.elf", directory / f"{name}.mint"
    for path in (binary, project):
        shutil.copyfile(FIXTURES / path.name, path)
    original, records = project.read_bytes(), saved(project)
    check(sum(map(len, records.values())) == total and all(OLD.fullmatch(identity) for part in records.values() for identity in part.values()),
          f"{name}: the project holds {total} names of 0.9")

    # Opening shows the names and says which are not shown. It does not write the project.
    entries = functions(binary, project)
    first = variables(binary, project, list(entries))
    shown = named(first)
    count, carried, lost = report(run(binary, project, "recovery"))
    check(count == total and carried >= least, f"{name}: {carried} of {count} names are found again, expected {least} of {total}")
    check(sum(map(len, shown.values())) == carried, f"{name}: the report says {carried}, {sum(map(len, shown.values()))} are shown")
    check(project.read_bytes() == original, f"{name}: opening does not change the project")
    for entry, part in shown.items():
        for user, identity in part.items():
            check(on_its_variable(user, identity) is not None, f"{name} {entry:#x}: {user} stands on {identity}")
        # Several functions of 0.9 can be one function now.
        parts = {was: given for was, given in records.items() if max(start for start in entries if start <= was) == entry}
        missing, told = sum(map(len, parts.values())) - len(part), sum(lost.get(was, 0) for was in parts)
        check(missing == told, f"{name} {entry:#x}: {missing} names are not shown, {told} are reported")
        for was, given in parts.items():
            # The slots of a function move together, and only if 0.9 began it elsewhere.
            own = [user for user in given if user.startswith("s_") and sum(user in other for other in parts.values()) == 1]
            shifts = {on_its_variable(user, part[user]) for user in own if user in part}
            check(len(shifts) <= 1 and (was != entry or shifts <= {0}), f"{name} {was:#x}: slots moved by {shifts}")
    word = next(entry for entry, symbol in entries.items() if symbol == "word")
    if any("gone" in part for part in records.values()):
        check("gone" not in shown[word], f"{name}: a name from before a patch is not shown")

    # A function that 0.9 began too late keeps its name, prototype and comment.
    for entry, header in late.items():
        text = run(binary, project, f"decompile {entry:#x}")
        check(f"\n{header}\n" in text, f"{name}: the header of {entry:#x}", text)
        if header == COLLECTED:
            check("keeps six words" in run(binary, project, f"listing {entry:#x}").splitlines()[0], f"{name}: the comment of {entry:#x}")

    # The next edit writes the present form, and reopening shows the same.
    text = run(binary, project, *(f"decompile {entry:#x}" for entry in entries))
    run(binary, project, f"edit {word:#x} bookmark looked", "undo", "redo")
    present = {entry: {user: identity for user, identity in part.items() if not OLD.fullmatch(identity)} for entry, part in saved(project).items()}
    check({entry: part for entry, part in present.items() if part} == {entry: part for entry, part in shown.items() if part}, f"{name}: the present form is saved")
    check(sum(map(len, saved(project).values())) == total, f"{name}: no name leaves the project")
    check(named(variables(binary, project, list(entries))) == shown, f"{name}: the same names after an edit and a reopening")
    again = run(binary, project, *(f"decompile {entry:#x}" for entry in entries))
    check(again == text, f"{name}: the same Pseudo-C after an edit and a reopening",
          "\n".join(f"{old}\n{new}" for old, new in zip(text.splitlines(), again.splitlines()) if old != new)[:2000])
    count, carried, lost_again = report(run(binary, project, "recovery"))
    check(carried == 0 and count == sum(lost.values()) == sum(lost_again.values()), f"{name}: only the lost names are still reported")

    # A patch takes the names of its own instruction only.
    run(binary, project, f"edit {constant:#x} patch {bytes.fromhex(patch).hex(' ')}")
    after = named(variables(binary, project, list(entries)))
    holder = max(entry for entry in entries if entry <= constant)
    places = {user: NEW.fullmatch(identity) for user, identity in shown[holder].items()}
    own = {user for user, place in places.items() if place and place.group(1, 2) == ("at", f"{constant:x}")}
    taken = shown[holder].keys() - after[holder].keys()
    check(own and taken == own, f"{name}: the patch at {constant:#x} takes {taken}, not {own}")
    check(all(after[entry] == shown[entry] for entry in shown if entry != holder), f"{name}: a patch leaves the other functions alone")
    run(binary, project, f"edit {constant:#x} patch {bytes.fromhex(before_patch).hex(' ')}")
    check(named(variables(binary, project, list(entries))) == shown, f"{name}: the original bytes bring the names back")
    return total, least


def damaged(directory):
    """Records that no version wrote are kept and reported, never applied to another variable."""
    binary, project = directory / "damaged.elf", directory / "damaged.mint"
    shutil.copyfile(FIXTURES / "aarch64.elf", binary)
    records = mint_merge.read_program(FIXTURES / "aarch64.mint")
    entry, value = next((address, value) for (address, kind), value in records.items() if kind == "locals" and "\ti16f0_" in value or kind == "locals" and address == 0x16EC)
    guard = value.split("ssa:")[1].split(":")[0]
    wrong = f"{int(guard, 16) ^ 1:x}"
    records[entry, "locals"] = value + f"ssa:{guard}:7fffffff\tno_such_value\t\nssa:{wrong}:1\tno_such_function\t\nstack:{wrong}:m10:3\tno_such_slot\t\n"
    project.write_bytes(mint_merge.encode_program(records))
    count, carried, lost = report(run(binary, project, "recovery"))
    total, least = CASES["aarch64"][:2]
    check(count == total + 3 and carried == least and lost[entry] >= 3, f"three unknown names more: {count}, {carried}, {lost}")
    check(not {"no_such_value", "no_such_function", "no_such_slot"} & set(named({entry: variables(binary, project, [entry])[entry]})[entry]), "unknown names are not shown")


def main():
    with tempfile.TemporaryDirectory(prefix="mint-release09-") as temporary, ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        directory = Path(temporary)
        extra = pool.submit(damaged, directory)
        rows = list(pool.map(lambda name: case(name, directory), CASES))
        extra.result()
    print(f"{sum(row[0] for row in rows)} names of 0.9 in {len(rows)} projects, at least {sum(row[1] for row in rows)} on the same variable")


main()
