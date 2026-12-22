"""A suggested layout is a hypothesis until accepted, then its fields appear and the result stays the same (TYPE-05)."""

from collections import Counter
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import semantic_differential_test as base

TOOL, COMPILER, CLANG, FIXTURE = sys.argv[1], sys.argv[2], sys.argv[3], Path(sys.argv[4])
FUNCTIONS = ("update", "copy_fields", "walk", "overlapping", "successor", "from_call")
# Offset and width of every member of the source structure.
MEMBERS = {0: 8, 8: 4, 12: 2, 16: 8}
SUPPORTED = {"u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"}
DRIVER = """
struct item { uint64_t next; int32_t key; uint16_t flags; int64_t value; };
static void fill(struct item *m) { memset(m, 0, 4 * sizeof *m); for (int i = 0; i < 4; ++i) {
  m[i].key = (int32_t)random_word(); m[i].flags = (uint16_t)random_word(); m[i].value = (int32_t)random_word(); m[i].next = i < 3 ? (uint64_t)&m[i + 1] : 0; } }
int main(void) { for (int round = 0; round < 500; ++round) {
  struct item before[4], m[4]; fill(m); memcpy(before, m, sizeof m); uint64_t extra = random_word() & 7;
#define orig_successor(a, b) orig_successor(a)
#define rec_successor(a, b) rec_successor(a)
#define COMPARE(name, first, second) { memcpy(m, before, sizeof m); uint64_t x = orig_##name(first, second); struct item after[4]; memcpy(after, m, sizeof m); \\
  memcpy(m, before, sizeof m); uint64_t y = rec_##name(first, second); if (x != y || memcmp(after, m, sizeof m)) { printf("MISMATCH " #name "\\n"); return 1; } }
  CALLS } return 0; }
"""


def check(condition, label, text=""):
    if not condition:
        raise SystemExit(f"layout acceptance: {label}\n{text}")


def mint(binary, project, *lines, fails=False):
    script = project.with_suffix(".txt")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = subprocess.run([TOOL, binary, "--project", project, "--script", script], capture_output=True, text=True, timeout=120)
    check((result.returncode != 0) == fails, f"{lines[0]} exits {result.returncode}", result.stdout[-1500:] + result.stderr[-1500:])
    return result.stderr if fails else result.stdout


def offers(binary, project, entry):
    return [line.split("\t") for line in mint(binary, project, f"layouts {entry}").splitlines()]


def fields_of(declaration):
    return {int(at): (name, kind) for name, kind, at in re.findall(r"(\w+):(\w+)@(\d+)", declaration)}


def equal(arch, stem, reports, directory):
    """Runs the recovered bodies against the source on the same objects."""
    objects = []
    for name, report in reports.items():
        source = directory / f"{stem}-{name}.c"
        source.write_text(base.PRELUDE + f"#define {name} rec_{name}\n" + base.recovered_unit(arch, name, report), encoding="utf-8")
        base.run(COMPILER, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", "-c", source, "-o", source.with_suffix(".o"))
        objects.append(source.with_suffix(".o"))
    calls = {"update": "COMPARE(update, (uint64_t)m, extra)", "copy_fields": "COMPARE(copy_fields, (uint64_t)&m[1], (uint64_t)&m[2])",
             "walk": "COMPARE(walk, (uint64_t)m, extra)", "overlapping": "COMPARE(overlapping, (uint64_t)m, extra)",
             "successor": "COMPARE(successor, (uint64_t)m, 0)", "from_call": "COMPARE(from_call, (uint64_t)m, extra)"}
    main = directory / f"{stem}-main.c"
    main.write_text(base.PRELUDE + "#include <string.h>\n#define EXPORT static __attribute__((noinline))\n" + "".join(f"#define {n} orig_{n}\n" for n in FUNCTIONS) +
                    FIXTURE.read_text(encoding="utf-8") + "".join(f"#undef {n}\nuint64_t rec_{n}();\n" for n in FUNCTIONS) + base.HELPERS +
                    "uint64_t op_undefined() { return 0xdeadbeefcafef00dull; }\n" + DRIVER.replace("CALLS", " ".join(calls[n] for n in reports)), encoding="utf-8")
    program = directory / f"{stem}.out"
    base.run(COMPILER, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", main, *objects, "-o", program)
    result = subprocess.run([program], capture_output=True, text=True, timeout=60)
    check(result.returncode == 0, f"{stem}: {result.stdout.strip()}", "\n".join(reports.values()))


def main():
    counts = Counter()
    with tempfile.TemporaryDirectory(prefix="mint-layouts-") as temporary:
        directory = Path(temporary)
        for arch in base.ARCHES:
            for level in ("O1", "O2"):
                stem = f"{arch}-{level}"
                binary, project = directory / f"{stem}.so", directory / f"{stem}.mint"
                base.run(CLANG, f"--target={arch}-linux-android28", f"-{level}", "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fuse-ld=lld", FIXTURE, "-o", binary)
                entry = dict(line.split("\t")[1::-1] for line in base.run(TOOL, binary, "functions").splitlines() if line.startswith("0x"))
                plain, typed = {}, {}
                for name in FUNCTIONS:
                    at = entry[name]
                    plain[name] = mint(binary, project, f"decompile {at}")
                    check(")->" not in plain[name] and f"Layout_{int(at, 16):x}_" not in mint(binary, project, "types"), f"{stem} {name}: a suggestion changes nothing", plain[name])
                    found = offers(binary, project, at)
                    if name == "overlapping":
                        check(found and all(row[3] == "withheld" and "overlaps" in row[4] for row in found), f"{stem}: contradicting accesses give no layout", str(found))
                        check("withheld" in mint(binary, project, f"accept-layout {at} {found[0][0]}", fails=True), f"{stem}: a withheld layout cannot be accepted")
                        counts["withheld"] += 1
                        typed[name] = plain[name]
                        continue
                    if name == "successor":
                        check(not found, f"{stem}: one field is not a layout", str(found))
                        typed[name] = plain[name]
                        continue
                    check(found, f"{stem} {name}: a layout is suggested", plain[name])
                    accepted = 0
                    while found:
                        identity, pointer, proposed, declaration, _ = found[0]
                        fields = fields_of(declaration)
                        check(fields and all(MEMBERS.get(offset) == int(kind[1:]) // 8 for offset, (_, kind) in fields.items()), f"{stem} {name}: fields exist in the source", declaration)
                        mint(binary, project, f"accept-layout {at} {identity}")
                        accepted += 1
                        counts["accepted"] += 1
                        check(accepted < 8, f"{stem} {name}: acceptance ends")
                        found = offers(binary, project, at)
                        text = mint(binary, project, f"decompile {at}")
                        for offset, (field, kind) in fields.items():
                            if kind in SUPPORTED:
                                check(re.search(rf"\(\({proposed}\*\)\(uintptr_t\)\w+\)->{field}\b", text), f"{stem} {name}: {field} is used by name", text)
                                counts["fields"] += 1
                        library = mint(binary, project, "types")
                        check(re.search(rf"analysis evidence, only the fields in use are known: {proposed}=.*\[sampled\]", library), f"{stem} {name}: the type stays marked as inferred", library)
                    typed[name] = mint(binary, project, f"decompile {at}")
                    check(mint(binary, project, f"decompile {at}") == typed[name], f"{stem} {name}: a reopened project shows the same text")
                    check("no layout is suggested" in mint(binary, project, f"accept-layout {at} {identity}", fails=True), f"{stem} {name}: a typed pointer has no offer")
                complete = [name for name in FUNCTIONS if "status: complete" in plain[name] and "status: complete" in typed[name]]
                check(len(complete) >= 5, f"{stem}: complete bodies", str(complete))
                equal(arch, f"{stem}-plain", {name: plain[name] for name in complete}, directory)
                equal(arch, f"{stem}-typed", {name: typed[name] for name in complete}, directory)
                counts["bodies equal to the source"] += 2 * len(complete)
                # A declaration of the user replaces the accepted one, in the code too.
                at, other = entry["update"], directory / f"{stem}-other.mint"
                identity = offers(binary, other, at)[0][0]
                text = mint(binary, other, f"accept-layout {at} {identity} Item", "type Item=struct{link:u64@0;count:i32@8;bits:u16@12;amount:i64@16}", f"decompile {at}")
                check("->count" in text and "->field_8" not in text, f"{stem}: the user's declaration wins", text)
                check("already exists" in mint(binary, other, f"accept-layout {entry['walk']} {offers(binary, other, entry['walk'])[0][0]} Item", fails=True), f"{stem}: a taken name is refused")
                undone = directory / f"{stem}-undo.mint"
                text = mint(binary, undone, f"accept-layout {at} {identity} Item", "undo", f"decompile {at}", "types")
                check(text.startswith(plain["update"]) and "Item" not in text, f"{stem}: one undo removes the type and its use", text)
    print("layout acceptance: " + ", ".join(f"{count} {name}" for name, count in counts.items()))


main()
