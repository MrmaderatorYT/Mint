#!/usr/bin/env python3
"""Memory facts of compiled code against a run of the same code in the interpreter (MEM-03, MEM-04).

usage: memory_trace_test.py trace_tool clang fixture.c [filter]

The machine code is interpreted, never executed. The tool plays the functions of the C library and of the unknown
code outside; every published store/load dependency, address and call effect has to hold in every run. Each case returns
the same number in all builds, so an instruction that is read wrongly does not pass for a fact.
"""
import subprocess
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from isa_inventory_targets import TARGETS

LIBRARY = "strlen strcpy strcat strchr strcmp strtol memcpy memmove memset malloc calloc realloc free qsort".split()
OUTSIDE = [f"outside_{name}" for name in ("show", "follow", "run", "forget", "find", "call")]
# Vector code of these targets is outside the interpreter.
EXTRA = {"x86_32": ["-fno-vectorize", "-fno-slp-vectorize"], "riscv64": ["-march=rv64gc"]}
LEVELS = ("O0", "O1", "O2", "Os")
SEEDS = 6
# Without a body or a contract a 32-bit x86 callee may remove its arguments, which ends the model for its callers.
# On RISC-V one local function takes arguments in registers the convention does not have.
MODELLED = {"x86_32": 0.44, "riscv32": 0.97, "riscv64": 0.97}


def run(*command, status=0):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=240, check=False)
    if status is not None and result.returncode != status:
        raise SystemExit(f"{command[0]}: exit {result.returncode}\n{' '.join(map(str, command))}\n{result.stdout[-1500:]}{result.stderr[-2500:]}")
    return result


def elf(clang, directory, mode, objects):
    """The C library as the contracts know it, and the unknown code left undefined."""
    soname, version, error = ("libc.so.6", "GLIBC_2.33", "__errno_location") if mode == "riscv32" else ("libc.so", "LIBC", "__errno")
    names, linker = [*LIBRARY, error], clang.parent / "ld.lld"
    source, script, code, library = (directory / f"{mode}-libc{suffix}" for suffix in (".s", ".map", ".o", ".so"))
    source.write_text(".text\n" + "".join(f".globl {n}\n.type {n},%function\n{n}:\n.long 0\n.size {n},.-{n}\n" for n in names))
    script.write_text(f"{version} {{ global: {'; '.join(names)}; }};\n")
    run(clang, *TARGETS[mode], "-c", source, "-o", code)
    run(linker, "-shared", "-soname", soname, "--version-script", script, code, "-o", library)
    for level, path in objects.items():
        run(linker, "-shared", "--no-as-needed", "--unresolved-symbols=ignore-all", path, library, "-o", path.with_suffix(".image"))


def windows(clang, directory, mode, objects):
    libraries = []
    for name, names in (("ucrtbase", [n for n in LIBRARY if not n.startswith("mem") and n != "strchr"] + ["_errno"]),
                        ("VCRUNTIME140", ["memcpy", "memmove", "memset", "strchr"]), ("outside", OUTSIDE)):
        definition = directory / f"{mode}-{name}.def"
        definition.write_text(f"LIBRARY {name}.dll\nEXPORTS\n" + "".join(f" {n}\n" for n in names))
        libraries.append(definition.with_suffix(".lib"))
        run(clang.parent / "llvm-lib", "/machine:x64", f"/def:{definition}", f"/out:{libraries[-1]}")
    marker = directory / f"{mode}-marker.s"  # The compiler asks for it where floating point is used.
    marker.write_text(".globl _fltused\n_fltused:\n.long 0\n")
    run(clang, "--target=x86_64-pc-windows-msvc", "-c", marker, "-o", marker.with_suffix(".o"))
    for level, path in objects.items():
        run(clang.parent / "lld-link", "/dll", "/noentry", "/nodefaultlib", f"/out:{path.with_suffix('.image')}", path, marker.with_suffix(".o"), *libraries)


def build(tool, clang, fixture, directory, mode):
    target = ["--target=x86_64-pc-windows-msvc", "-mno-stack-arg-probe"] if mode == "windows64" else [*TARGETS[mode], "-fPIC", *EXTRA.get(mode, [])]
    objects = {level: directory / f"{mode}-{level}.o" for level in LEVELS}
    for level, path in objects.items():
        run(clang, *target, f"-{level}", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-w", "-c", fixture, "-o", path)
    (windows if mode == "windows64" else elf)(clang, directory, mode, objects)
    return {level: run(tool, path.with_suffix(".image"), SEEDS, status=None) for level, path in objects.items()}


def main():
    tool, clang, fixture = Path(sys.argv[1]), Path(sys.argv[2]).resolve(), Path(sys.argv[3])
    wanted = sys.argv[4] if len(sys.argv) > 4 else ""
    modes, errors, values, totals = [mode for mode in (*TARGETS, "windows64") if wanted in mode], [], defaultdict(dict), [0] * 8
    cases = {line.split("run_")[1].split("(")[0] for line in fixture.read_text().splitlines() if line.startswith("EXPORT uint32_t run_")}
    with tempfile.TemporaryDirectory(prefix="mint-memory-trace-") as temporary, ThreadPoolExecutor(4) as pool:
        results = dict(zip(modes, pool.map(lambda mode: build(tool, clang, fixture, Path(temporary), mode), modes)))
    for mode, levels in results.items():
        for level, result in levels.items():
            label, rows = f"{mode}-{level}", [line.split("\t") for line in result.stdout.splitlines()]
            errors += [f"{label}: {' '.join(row[1:])}" for row in rows if row[0] == "wrong"]
            facts = next((list(map(int, row[1:])) for row in rows if row[0] == "facts"), None)
            if result.returncode not in (0, 1) or facts is None:
                errors.append(f"{label}: exit {result.returncode}: {result.stderr[-600:]}")
                continue
            for row in rows:
                if row[0] == "case":
                    values[row[1], row[2]][label] = row[3]
            functions, modelled, loads, strict, model, assumed, exercised, checks = facts
            print(f"{label}: {modelled} of {functions} functions modelled; {loads} loads, reaching stores strict {strict}, model {model} ({assumed} assumed), {exercised} met in a run; {checks} checks")
            totals = [total + fact for total, fact in zip(totals, facts)]
            if modelled < functions * MODELLED.get(mode, 1):
                errors.append(f"{label}: the model covers {modelled} of {functions} functions")
            if model < strict or exercised < model * 0.9 or checks < 3000:
                errors.append(f"{label}: too little was checked")
    for (case, seed), found in sorted(values.items()):
        usual, *others = sorted(set(found.values()), key=lambda value: -list(found.values()).count(value))
        if others:
            errors.append(f"{case} {seed}: {usual} in most builds, not in {({label: value for label, value in found.items() if value != usual})}")
    if {case for case, _ in values} != {f"run_{case}" for case in cases} or len(values) != len(cases) * SEEDS:
        errors.append(f"{len(values)} of {len(cases) * SEEDS} runs have a result")
    if totals[4] < totals[3] * 2:
        errors.append(f"the model finds {totals[4]} reaching stores, the strict analysis {totals[3]}")
    print("\n".join(errors[:60]))
    print(f"memory trace: {sum(map(len, results.values()))} builds, {len(cases)} cases, reaching stores strict {totals[3]}, model {totals[4]}, {totals[7]} checks, {len(errors)} differences")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
