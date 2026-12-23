"""The arguments of calls whose callee nobody declared (ABI-03).

The callers of the fixture are declared, what they call is not. On AArch64 and x86-64 the recovered callers run
against the original callees, so a lost, moved or invented argument changes a result. On every target the shape
of each call is compared with the source as well. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from semantic_differential_test import HELPERS, IMAGE_BASE, PRELUDE, driver, mapped_image, recovered_unit, run

LEVELS = ("O0", "O1", "O2", "Os")
SHARED = ["-shared", "-fPIC", "-Wl,-Bsymbolic", "-Wl,--unresolved-symbols=ignore-all"]
# How a target passes a word, a 64-bit integer, a double and a float: "w" is one integer register or stack
# slot, "f" a floating-point register, "" something that is only announced.
WIDE = {"w": "w", "W": "w", "d": "f", "f": "f"}
NARROW = {"w": "w", "W": "ww", "d": "ww", "f": "w"}
TARGETS = {
    "aarch64": (["--target=aarch64-linux-android28", *SHARED], WIDE), "x86_64": (["--target=x86_64-linux-android28", *SHARED], WIDE),
    "aarch64_be": (["--target=aarch64_be-linux-gnu", *SHARED], WIDE),
    "riscv64": (["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d", *SHARED], WIDE),
    "riscv32": (["--target=riscv32-unknown-elf", "-march=rv32gc", "-mabi=ilp32d", *SHARED], {"w": "w", "W": "ww", "d": "f", "f": "f"}),
    "arm": (["--target=armv7a-linux-androideabi28", "-marm", *SHARED], NARROW),
    "thumb": (["--target=armv7a-linux-androideabi28", "-mthumb", *SHARED], NARROW),
    # Floating-point registers of this convention hold several arguments each. The call says that there can be more.
    "armhf": (["--target=armv7a-linux-gnueabihf", "-marm", "-mfpu=neon", "-mfloat-abi=hard", *SHARED], {"w": "w", "W": "ww", "d": "", "f": ""}),
    "x86_32": (["--target=i686-linux-android28", "-mstackrealign", *SHARED], NARROW),
}
ARM = ("arm", "thumb", "armhf")
EXECUTED = ("aarch64", "x86_64")
CALLEES = {
    "take1": "w", "take2": "ww", "take3": "www", "wide2": "WW", "wide_mixed": "wWw", "wide_last": "wwwW", "many": "W" * 10, "real1": "d", "real2": "dd",
    "real_mixed": "wdwdw", "single2": "fwf", "halved": "d", "relay": "www", "relay_twice": "www", "relay_real": "dd", "stop": "w",
    "kept": "w", "kept_wide": "W", "low_byte": "w", "kept_real": "d", "relay_kept": "w",
    "checked": "ww", "scanned": "ww", "store_pair": "wdd", "store_singles": "wffff", "local3": "www", "local4": "wwww",
}
U2, U64, REAL = "uint32_t(uint32_t a, uint32_t b)", "uint64_t(uint64_t a, uint64_t b)", "uint64_t(double a, double b)"
# The callers: prototype, kind of the driver, and what they call. A number is a constant the source passes there.
CALLERS = {
    "passed_on": (U2, "word", ["take3 . . 7"]),
    "passed_swapped": (U2, "word", ["take3 . 9 ."]),
    "joined": (U2, "word", ["take3 . . 5"]),
    "joined_calls": (U2, "word", ["take1 .", "take2 . ."]),
    "loaded_again": (U2, "word", ["take1 .", "take2 . 1", "take2 . ."]),
    "through": (U2, "word", ["relay_twice . . 6"]),
    "result_passed": (U2, "word", ["take1 .", "take2 . ."]),
    "in_loop": (U2, "word", ["take3 . . ."]),
    "behind_check": (U2, "word", ["checked . .", "checked . 11"]),
    "behind_hints": (U2, "word", ["take3 . . 19"]),
    "scans": (U2, "word", ["scanned . .", "scanned . 48"]),
    "to_local": (U2, "word", ["local3 . . 13", "local3 . 14 .", "local4 . . 15 .", "local4 16 . . 17"]),
    "passed_wide": (U64, "wide", ["wide2 . .", "wide_mixed . . 4", "wide_last . 8 . ."]),
    "on_the_stack": (U64, "wide", ["many . . 21 22 23 24 25 26 . ."]),
    "not_counted": (U64, "wide", []),
    "also_read": (U64, "wide", []),
    "real_passed": (REAL, "f64", ["real2 . ."]),
    "real_swapped": (REAL, "f64", ["real2 . .", "real1 ."]),
    "real_joined": (REAL, "f64", ["real2 . ."]),
    "real_between": (REAL, "f64", ["real_mixed 31 . 32 . 33", "relay_real . ."]),
    "real_result": (REAL, "f64", ["halved .", "real2 . ."]),
    "real_single": ("uint32_t(float a, float b)", "f32", ["single2 . 34 ."]),
    "real_stored": (REAL, "f64", ["store_pair . . ."]),
    "singles_stored": ("uint32_t(float a, float b)", "f32", ["store_singles . . . . ."]),
    "result_kept": (U2, "word", ["kept .", "low_byte .", "relay_kept ."]),
    "wide_kept": (U64, "wide", ["kept_wide ."]),
    "real_kept": (REAL, "f64", ["kept_real ."]),
    "unknown_target": ("uint32_t(uint64_t fn, uint32_t* p, uint32_t v)", "callback", []),
    # What a function hands on is known from the function that gets it.
    "relay": ("uint32_t(uint32_t a, uint32_t b, uint32_t c)", None, ["take3 . . ."]),
    "relay_twice": ("uint32_t(uint32_t a, uint32_t b, uint32_t c)", None, ["relay . . ."]),
    "relay_real": (REAL, None, ["real2 . ."]),
}
INFERRED = "Call signature is inferred from the code of the callee"
MORE = "A call can have more arguments than are shown"
SECOND_WORD = "A register the call may overwrite is read afterwards"


def reasons_for(target, name):
    """What the engine has to say about the calls it reconstructed, and what it may say besides."""
    required, possible = {INFERRED}, {MORE} if name in ("also_read", "real_kept") else set()
    if name == "unknown_target":
        return {"Indirect call signature is unknown"}, {"Indirect call target unproven: unknown path, mutable memory, unsupported operation or invalid target"}
    if TARGETS[target][1] is not WIDE:
        # The second word of a 64-bit result is not followed.
        possible.add(SECOND_WORD)
        if name == "not_counted" or (name == "also_read" and target == "x86_32"):
            required.add(MORE)  # The rest is on the stack.
        if any(kind in "df" and not TARGETS[target][1][kind] for row in CALLERS[name][2] for kind in CALLEES[row.split()[0]]):
            required.add(MORE)
        if name == "real_joined" and target in ARM:
            possible.add("Machine value is undefined or unmodeled")  # Exception flags of a comparison.
    return required, possible


def unknown_allowed(target, name):
    """An argument shown as unknown is accepted where it is a second result word, or a register left out."""
    return (name == "real_result" and target in ARM) or (name == "not_counted" and target == "riscv32")


# How the pseudo-C writes a call through a pointer.
POINTER_CALL = """static uint64_t call(uintptr_t target, uint64_t a, uint64_t b, uint64_t c) {
  return ((uint64_t(*)(uint64_t, uint64_t, uint64_t))target)(a, b, c); }
"""
CALL = re.compile(r"\(\((\w+)\(\*\)\(([^()]*)\)\)(\w+)\)\(")


def arguments_at(text, start):
    """The arguments of a call, split at the commas that belong to it. `start` is behind the parenthesis."""
    parts, depth, begin = [], 0, start
    for token in re.compile(r'"(?:\\.|[^"\\])*"|[(\[{]|[)\]}]|,').finditer(text, start):
        depth += (token[0] in "([{") - (token[0] in ")]}")
        if (token[0] == "," and depth == 0) or depth < 0:
            parts.append(text[begin:token.start()].strip())
            begin = token.end()
        if depth < 0:
            return [part for part in parts if part]
    raise RuntimeError("a call without its closing parenthesis")


def shape(types, units):
    """Storage of the shown parameters: words and floating-point registers are counted separately."""
    found = "".join(units["W" if kind == "uint64_t" else {"double": "d", "float": "f"}.get(kind, "w")] for kind in types)
    return found.count("w"), found.count("f")


def expected_shape(target, kinds):
    """The same for the parameters of the source. 32-bit ARM aligns 64-bit values: a register it leaves out is
    not shown, a stack word is."""
    units = TARGETS[target][1]
    found = "".join(units[kind] for kind in kinds)
    words, register, stack = found.count("w"), 0, 0
    if target in ARM:
        for size in (len(units[kind]) for kind in kinds):
            register += size == 2 and register % 2
            if register + size <= 4:
                register += size
                continue
            words += size == 2 and stack % 2
            stack += size + (size == 2 and stack % 2)
            register = 4
    return words, found.count("f")


def compare_calls(target, name, report, units):
    """Problems of the calls one function shows, compared with its source."""
    problems, seen = [], set()
    expected = {}
    for row in CALLERS[name][2]:
        callee, *values = row.split()
        expected.setdefault(callee, []).append(values)
    for match in CALL.finditer(report):
        callee, types = match[3], [part.strip() for part in match[2].split(",") if part.strip() not in ("", "void")]
        shown = arguments_at(report, match.end())
        line = report[report.rfind("\n", 0, match.start()) + 1:report.find("\n", match.end())].strip()
        if any("op_undefined" in part or "op_abi_stack_argument" in part for part in shown) and not unknown_allowed(target, name):
            problems.append(f"{name}: an argument is unknown: {line}")
        if callee == "collect":
            # 32-bit x86 passes everything on the stack, so its code does not look different.
            if target != "x86_32" and types[1:] != ["..."]:
                problems.append(f"{name}: one parameter in front of the ellipsis expected: {line}")
            if units is WIDE and MORE not in report and len(shown) - 1 != len(re.findall("[wud]", shown[0])):
                problems.append(f"{name}: an unnamed argument is missing or invented: {line}")
            continue
        if callee not in CALLEES or callee not in expected:
            continue
        kinds = CALLEES[callee]
        if callee == "kept_real" and MORE in report and not types:
            seen.add(callee)  # Nothing in the callee says whether it is a float or a double.
            continue
        if shape(types, units) != expected_shape(target, kinds) or len(shown) != len(types):
            problems.append(f"{name}: {callee} takes {kinds}: {line}")
            continue
        seen.add(callee)
        # The integers among them, in their order. What is passed in memory shows no constant.
        if target == "x86_32" or any(units[kind] == "ww" for kind in kinds):
            continue
        integers = [part for part, kind in zip(shown, types) if kind not in ("double", "float")]
        rows = [[value for value, kind in zip(row, kinds) if units[kind] == "w"] for row in expected[callee]]
        if not any(all(value == "." or part[0] == "*" or part == f"{int(value):#x}" for part, value in zip(integers, row)) for row in rows):
            problems.append(f"{name}: {callee} gets other constants: {line}")
    for callee in expected.keys() - seen:
        problems.append(f"{target} {name}: no correct call of {callee}")
    return problems


def build(clang, fixture, target, level, directory):
    image = directory / f"{target}-{level}.so"
    base = [f"-Wl,--image-base={IMAGE_BASE:#x}"] if target in EXECUTED else []
    run(clang, *TARGETS[target][0], *base, f"-{level}", "-ffreestanding", "-nostdlib", "-ffp-contract=off", "-fuse-ld=lld", "-w", fixture, "-o", image)
    return image


def reports_of(tool, image, declared):
    """The report of every caller, with the callers of `declared` declared and nothing else."""
    symbols = dict(reversed(line.split("\t")[:2]) for line in run(tool, image, "functions").splitlines() if line.startswith("0x"))
    missing = sorted(set(CALLERS) - set(symbols))
    if missing:
        raise RuntimeError(f"{image.stem}: functions not discovered: {missing}")
    lines = [f"edit {symbols[name]} prototype {CALLERS[name][0]}" for name in CALLERS if name in declared]
    lines += [f"decompile {symbols[name]}" for name in CALLERS]
    script = image.with_suffix(".txt")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    project = image.with_suffix(".mint")
    project.unlink(missing_ok=True)
    output = run(tool, image, "--project", project, "--allow-edits", "--script", script)
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]
    if len(reports) != len(CALLERS):
        raise RuntimeError(f"{image.stem}: expected {len(CALLERS)} reports, got {len(reports)}")
    return dict(zip(CALLERS, reports))


def reasons_of(report):
    return set(re.findall(r"(?m)^/\* (?:partial|unsupported|budget-exhausted|error): (.*?) \(0x[0-9a-f]+\)", report))


def execute(compiler, fixture, image, reports, directory):
    """Runs every recovered caller next to the original one. Both call the same callees."""
    arch, stem = image.stem.rsplit("-", 1)[0], image.stem
    names = [name for name, (_, kind, _) in CALLERS.items() if kind and name in reports]
    declarations = "".join(f"extern {p.split('(')[0]} rec_{n}({p.split('(', 1)[1]};\n" for n in names for p in [CALLERS[n][0]])
    callees = "".join(f"extern void {name}(void);\n" for name in (*CALLEES, "collect"))
    objects, problems = [], []
    for name in names:
        source = directory / f"{stem}-{name}.c"
        source.write_text(PRELUDE + f"#define {name} rec_{name}\n" + declarations + callees + POINTER_CALL + recovered_unit(arch, name, reports[name]), encoding="utf-8")
        try:
            run(compiler, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", "-c", source, "-o", source.with_suffix(".o"))
            objects.append((name, source.with_suffix(".o")))
        except RuntimeError as error:
            problems.append(f"{stem} {name}: does not compile: {str(error)[-900:]}")
    usable = [name for name, _ in objects]
    harness = directory / f"{stem}-main.c"
    # Local functions of the fixture are called by the recovered code from another file.
    original = fixture.read_text(encoding="utf-8").replace("static __attribute__((noinline)) u32 local", "CALLEE u32 local")
    harness.write_text(
        PRELUDE + "#define EXPORT static __attribute__((noinline))\n" + "".join(f"#define {n} orig_{n}\n" for n in names) + original +
        "".join(f"#undef {n}\n" for n in names) + declarations + HELPERS + "uint64_t op_undefined() { return 0xdeadbeefcafef00dull; }\n"
        "static void fail(const char *n, uint64_t a, uint64_t b, uint64_t x, uint64_t y) {\n"
        "  printf(\"%s(%llx, %llx): expected %llx, got %llx\\n\", n, (unsigned long long)a, (unsigned long long)b, (unsigned long long)x, (unsigned long long)y); }\n" +
        "".join(driver(n, CALLERS[n][0], CALLERS[n][1]) for n in usable) + mapped_image(image) +
        "int main(void) { map_image(); setvbuf(stdout, 0, _IONBF, 0);\n" + "".join(f"  puts(\"BEGIN {n}\"); check_{n}(); puts(\"END {n}\");\n" for n in usable) +
        "  return 0; }\n", encoding="utf-8")
    executable = directory / f"{stem}.out"
    run(compiler, "-std=gnu11", "-O1", "-w", harness, *(path for _, path in objects), "-o", executable)
    result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=60, check=False)
    blocks = dict(re.findall(r"(?ms)^BEGIN (\w+)\n(.*?)^END \1$", result.stdout))
    for name in usable:
        detail = blocks.get(name, f"stopped with {result.returncode}").strip()
        if detail:
            problems.append(f"{stem} {name}: {detail}\n{reports[name]}")
    return len(usable), problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool"); parser.add_argument("compiler"); parser.add_argument("clang")
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--only")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mint-arguments-") as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)

        def one(job):
            target, level = job
            image = build(args.clang, args.fixture, target, level, directory)
            problems, executed = [], 0
            # Nothing is declared here, as in a file somebody just opened.
            for name, report in reports_of(args.tool, image, ()).items():
                # The result travels in an x87 register, whose instructions have no model.
                if target == "x86_32" and name in ("real_result", "real_kept"):
                    continue
                problems += [f"{target} {level} {row}" for row in compare_calls(target, name, report, TARGETS[target][1])]
                if name != "unknown_target" and "Inferred call signatures: " not in report:
                    problems.append(f"{target} {level} {name}: the report does not say that calls are inferred")
                required, possible = reasons_for(target, name)
                found = reasons_of(report)
                if found - required - possible or required - found:
                    problems.append(f"{target} {level} {name}: reasons {sorted(found)}")
            if target in EXECUTED:
                declared = reports_of(args.tool, image, CALLERS)
                # A call that says it is incomplete is not run.
                executed, wrong = execute(args.compiler, args.fixture, image, {name: report for name, report in declared.items() if MORE not in report}, directory)
                problems += wrong
            return executed, problems

        jobs = [(target, level) for target in TARGETS for level in LEVELS if not args.only or args.only == f"{target}-{level}"]
        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(one, jobs))
    problems = [problem for _, found in outcomes for problem in found]
    print(f"{len(jobs)} images, {sum(executed for executed, _ in outcomes)} recovered callers executed, {len(problems)} problems")
    for problem in problems[:12]:
        print(f"call arguments: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
