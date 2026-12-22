"""Runs lifted code of the semantic fixtures in the interpreter against the host build of the same source.

Seven execution modes and big-endian AArch64. The analyzed ELF is only read; what runs natively is the repository's own C.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from isa_inventory_targets import TARGETS  # noqa: E402
from semantic_differential_test import F32, F64, FUNCTIONS, FLOATING, SMALL_FIRST, WIDE, WORD  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
KINDS = {"uint32_t": "w", "int32_t": "w", "uint64_t": "d", "int64_t": "d", "float": "f", "double": "g", "void": "v"}
CTYPE = {"w": "uint32_t", "d": "uint64_t", "f": "float", "g": "double"}
ELEMENT = {"uint8_t": 1, "int8_t": 1, "char": 1, "uint16_t": 2, "int16_t": 2, "uint32_t": 4, "int32_t": 4, "float": 4, "uint64_t": 8, "int64_t": 8, "double": 8}
WIDE_ONLY = {"multiply_high", "wide_add", "wide_shift", "wide_compare"}  # __int128 is absent on 32-bit targets.
# The bare riscv32 target has no library; an address outside the image marks these as calls.
HELPERS = ("__divdi3", "__udivdi3", "__moddi3", "__umoddi3", "__fixdfdi", "__floatdidf", "__floatundidf", "__floatdisf", "__muldi3", "sqrtf", "floor", "ceil", "trunc", "rint",
           "floorf", "ceilf", "truncf", "rintf", "nearbyint", "nearbyintf")
# Functions that must run to the same result; raise a number when coverage grows.
FLOOR = {"aarch64_be-O0": 89, "aarch64_be-O2": 85, "aarch64-O0": 91, "aarch64-O2": 93, "x86_64-O0": 91, "x86_64-O2": 93, "x86_32-O0": 53, "x86_32-O2": 51, "arm-O0": 72, "arm-O2": 76,
         "thumb-O0": 74, "thumb-O2": 76, "riscv64-O0": 82, "riscv64-O2": 74, "riscv32-O0": 77, "riscv32-O2": 79}
# Leaving any of these unexecuted needs a reason stated here; anything else is an error.
SKIPS = ("call", "unmodelled", "x87 result")


def run(*command, check=True):
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=300, check=False)
    if check and result.returncode:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-1500:]}")
    return result.stdout


def load(kind, text):
    return f"op_bits_f32({text})" if kind == "f" else f"op_bits_f64({text})" if kind == "g" else text


def store(kind, text):
    return f"op_f32_bits({text})" if kind == "f" else f"op_f64_bits({text})" if kind == "g" else f"(uint64_t)({CTYPE[kind]})({text})"


def driver(name, prototype, group):
    """C that prints the vectors of one function."""
    result, arguments = re.match(r"(\w+)\((.*)\)", prototype).groups()
    result, types = KINDS[result], [a.strip().rsplit(" ", 1)[0] for a in arguments.split(",")]
    if group in ("callback", "ten", "mixed", "bump"):
        return ""
    if group in ("buffers", "memory", "array"):
        width = {"buffers": 640, "memory": 16, "array": 36}[group]
        second = "320" if group == "buffers" else "o" if group == "memory" else "0"
        call = {"buffers": f"{name}((void*)m, (void*)(m + 320), n)", "memory": f"{name}((void*)(m + 4), (void*)(m + o))", "array": f"{name}((void*)m, n)"}[group]
        shown = {"buffers": f'"p0 p140 w%x", n', "memory": '"p4 p%x", o', "array": '"p0 w%x", n'}[group]
        floats = "float*" in types or "double*" in types
        value = "random_word() & 0x3fffffffu" if floats else "random_word()"
        body = f"  {CTYPE[result]} x = {call}; printf(\"= %llx \", (unsigned long long){store(result, 'x')});" if result != "v" else f"  {call}; printf(\"= 0 \");"
        step = {"buffers": "for (unsigned n = 0; n < 64; n += 1 + n / 8) { unsigned o = 0;", "memory": "for (unsigned o = 0; o < 16; o += 4) { unsigned n = 0;",
                "array": "for (unsigned n = 0; n < 9; ++n) { unsigned o = 0;"}[group]
        return (f"static void print_{name}(void) {{ {step} (void)o; (void)n; _Alignas(16) uint8_t m[640];\n"
                f"  for (unsigned i = 0; i < 160; ++i) {{ uint32_t v = {value}; memcpy(m + i * 4, &v, 4); }}\n"
                f"  char before[1281]; hex(before, m, {width}); printf(\"{name} {result} \" {shown.split(',')[0]} \" \", {shown.split(', ')[1]});\n"
                f"{body} char after[1281]; hex(after, m, {width}); printf(\"%s %s\\n\", before, after); }} }}\n")
    values = {"word": WORD, "wide": WIDE, "f32": F32, "f64": F64}[group]
    if name in SMALL_FIRST:
        values = ("0", "1", "2", "3", "7", "20")
    kinds = [KINDS[t] for t in types]
    text = ", ".join(f"{v}ull" for v in values)
    passed = ", ".join(load(kind, f"({'uint32_t' if kind == 'f' else 'uint64_t'})v[{index}]") for kind, index in zip(kinds, "ij"))
    shown = " ".join(f"{kind}%llx" for kind in kinds)
    masks = ", ".join(f"(unsigned long long)({'uint32_t' if kind in 'wf' else 'uint64_t'})v[{index}]" for kind, index in zip(kinds, "ij"))
    return (f"static void print_{name}(void) {{ static const uint64_t v[] = {{{text}}};\n"
            f"  for (unsigned i = 0; i < {len(values)}; ++i) for (unsigned j = i % 3; j < {len(values)}; j += 3) {{ {CTYPE[result]} x = {name}({passed});\n"
            f"    printf(\"{name} {result} {shown} = %llx\\n\", {masks}, (unsigned long long){store(result, 'x')}); }} }}\n")


def vectors(compiler, suite, functions, directory):
    text = (Path(__file__).resolve().parents[2] / "docs/user/mint_pseudo_c.h").read_text(encoding="utf-8")
    source = directory / f"{suite}-vectors.c"
    source.write_text(
        '#pragma clang diagnostic ignored "-Wdeprecated-non-prototype"\n#include <stdio.h>\n#include <string.h>\n' + text +
        "uint64_t op_undefined() { return 0; }\n" + (FIXTURES / f"{suite}.c").read_text(encoding="utf-8") +
        "static uint32_t random_state = 7;\nstatic uint32_t random_word(void) { random_state = random_state * 1664525u + 1013904223u; return random_state ^ random_state >> 15; }\n"
        "static void hex(char *to, const uint8_t *from, unsigned n) { for (unsigned i = 0; i < n; ++i) sprintf(to + i * 2, \"%02x\", from[i]); }\n" +
        "".join(driver(name, *entry) for name, entry in functions.items()) + "int main(void) {\n" +
        "".join(f"  print_{name}();\n" for name, entry in functions.items() if driver(name, *entry)) + "}\n", encoding="utf-8")
    run(compiler, "-std=gnu11", "-O1", "-ffp-contract=off", "-w", source, "-o", source.with_suffix(""))
    return run(source.with_suffix("")).splitlines()


def swapped(line, functions):
    """The vector for a big-endian target: every element of the buffer keeps its value, not its bytes."""
    head, tail = line.split(" = ")
    fields = tail.split(" ")
    if len(fields) < 3:
        return line
    types = [a.strip().rsplit(" ", 1)[0] for a in re.search(r"\((.*)\)", functions[head.split(" ")[0]][0]).group(1).split(",")]
    widths = [ELEMENT[t.replace("const ", "").strip().rstrip("*").strip()] for t in types if "*" in t]
    second = int(re.search(r" p[0-9a-f]+ p([0-9a-f]+)", head).group(1), 16) if len(widths) == 2 else None

    def turn(text):
        data, parts = bytes.fromhex(text), []
        for part, width in ((data[:320], widths[0]), (data[320:], widths[-1])) if second == 320 else ((data, widths[0]),):
            parts += [part[at:at + width][::-1] for at in range(0, len(part), width)]
        return b"".join(parts).hex()

    if second != 320 and len(set(widths)) > 1:
        return None  # Two views of the same bytes: the C source itself depends on the byte order.
    return f"{head} = {fields[0]} {turn(fields[1])} {turn(fields[2])}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool"); parser.add_argument("compiler"); parser.add_argument("clang")
    parser.add_argument("--only", help="mode or mode-level")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--coverage", type=Path, help="write which instructions ran in functions with a correct result")
    arguments = parser.parse_args()
    targets = TARGETS | {"aarch64_be": ["--target=aarch64_be-linux-gnu"]}
    suites = {"semantic_differential": FUNCTIONS, "semantic_differential_fp": FLOATING}
    with tempfile.TemporaryDirectory(prefix="mint-machine-") as temporary:
        directory, lines = Path(temporary), {}
        for suite, functions in suites.items():
            lines[suite] = vectors(arguments.compiler, suite, functions, directory)

        def one(job):
            mode, level, suite = job
            stem = f"{mode}-{level}-{suite}"
            chosen = [line for line in lines[suite] if mode in ("aarch64", "aarch64_be", "x86_64", "riscv64") or line.split(" ", 1)[0] not in WIDE_ONLY]
            if mode == "aarch64_be":
                chosen = [line for line in (swapped(line, suites[suite]) for line in chosen) if line]
            table = directory / f"{stem}.txt"
            table.write_text("\n".join(chosen) + "\n", encoding="utf-8")
            run(arguments.clang, *targets[mode], f"-{level}", "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-ffp-contract=off", "-fuse-ld=lld", "-w",
                "-Wl,-Bsymbolic", "-Wl,--unresolved-symbols=ignore-all", *(["-Wl,--defsym=" + name + "=0x7ffff000" for name in HELPERS] if mode == "riscv32" else []), FIXTURES / f"{suite}.c", "-o", directory / f"{stem}.so")
            return stem, [row.split("\t") for row in run(arguments.tool, directory / f"{stem}.so", table, check=False).splitlines() if row.count("\t") in (2, 4)]

        jobs = [(mode, level, suite) for mode in targets for level in ("O0", "O2") for suite in suites
                if not arguments.only or f"{mode}-{level}".startswith(arguments.only)]
        with ThreadPoolExecutor(4) as pool:
            outcomes = dict(pool.map(one, jobs))
    failures, totals, covered = [], {}, []
    for stem, rows in outcomes.items():
        count = totals.setdefault("-".join(stem.split("-")[:2]), Counter())
        mode = {"arm": "arm32"}.get(stem.split("-", 1)[0], stem.split("-", 1)[0])
        if mode != "aarch64_be":  # The inventory has one row for both byte orders.
            covered += ["\t".join((mode, *row[1:])) for row in rows if row[0] == "#"]
        rows = [row for row in rows if row[0] != "#"]
        if not rows:
            failures.append(f"{stem}: no result")
        for name, state, detail, *rest in rows:
            count[state] += 1
            if state == "equal":
                count["vectors"] += int(detail)
                count["unknown vectors"] += int(rest[0])
                if arguments.verbose and rest[1]:
                    print(f"{stem} {name}: {rest[0]} unknown, {rest[1]}")
            elif state == "unknown":
                if arguments.verbose:
                    print(f"{stem} {name}: all unknown, {detail}")
            elif state == "wrong" or not detail.startswith(SKIPS):
                failures.append(f"{stem} {name}: {detail}")
            elif arguments.verbose:
                print(f"{stem} {name}: {detail}")
    if arguments.coverage:
        arguments.coverage.write_text("\n".join(covered) + "\n", encoding="utf-8")
    for stem, count in totals.items():
        print(f"{stem:12} {count['equal']:3} functions equal over {count['vectors']} vectors ({count['unknown vectors']} unknown), "
              f"{count['unknown']} only unknown, {count['skipped']} not executed")
        if count["equal"] < FLOOR[stem]:
            failures.append(f"{stem}: only {count['equal']} functions equal, {FLOOR[stem]} expected")
    for failure in failures:
        print(f"machine execution: {failure}", file=sys.stderr)
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
