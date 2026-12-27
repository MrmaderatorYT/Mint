"""What a function without a declaration returns (BLK-20).

The header of the pseudo-C has to name the result the source has: none, a word or a floating-point value, and
`prototypes` has to agree with it. On AArch64 and x86-64 the recovered functions run against the original ones, so
the value behind `return` is compared as well. A second fixture has the stack check of the Windows runtime, which is
called between the instruction that sets the result and the return. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from semantic_differential_test import IMAGE_BASE, KEPT, PRELUDE, mapped_image, recovered_unit, run

LEVELS = ("O0", "O1", "O2", "Os")
SHARED = ["-shared", "-fPIC", "-fuse-ld=lld", "-Wl,-Bsymbolic", "-Wl,--unresolved-symbols=ignore-all"]
WINDOWS = ["-shared", "-fuse-ld=lld", "-Wl,/noentry"]
TARGETS = {
    "aarch64": ["--target=aarch64-linux-android28", *SHARED], "x86_64": ["--target=x86_64-linux-android28", *SHARED],
    "aarch64_be": ["--target=aarch64_be-linux-gnu", *SHARED],
    "riscv64": ["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d", *SHARED],
    "riscv32": ["--target=riscv32-unknown-elf", "-march=rv32gc", "-mabi=ilp32d", *SHARED],
    "arm": ["--target=armv7a-linux-androideabi28", "-marm", *SHARED],
    "thumb": ["--target=armv7a-linux-androideabi28", "-mthumb", *SHARED],
    "armhf": ["--target=armv7a-linux-gnueabihf", "-marm", "-mfpu=neon", "-mfloat-abi=hard", *SHARED],
    "x86_32": ["--target=i686-linux-android28", "-mstackrealign", *SHARED],
    "pe64": ["--target=x86_64-pc-windows-msvc", *WINDOWS],
    "pe32": ["--target=i686-pc-windows-msvc", *WINDOWS],
    "pe64_arm": ["--target=aarch64-pc-windows-msvc", *WINDOWS],
}
# Registers of the first words and of the first floating-point values, as the header names them.
EXECUTED = {"aarch64": ("a_x0 a_x1 a_x2 a_x3", "a_q"), "x86_64": ("a_rdi a_rsi a_rdx a_rcx", "a_xmm"), "pe64": ("a_rcx a_rdx a_r8 a_r9", "a_xmm")}
# Result and parameters: "p", "D", "F" and "V" point at words, doubles, floats and vectors, "w", "d", "f" and "v"
# are one of them. "pointer" is a word that points into the first argument, "long" has eight bytes on every machine, and
# "never" does not come back.
FUNCTIONS = {
    "clear": ("void", "p"), "work": ("word", "w"), "half": ("double", "d"), "half_single": ("float", "f"),
    "same_after_call": ("pointer", "pw"), "second_after_call": ("word", "pw"), "next_after_call": ("pointer", "p"),
    "same_second": ("word", "pw"), "same_first": ("word", "wp"),
    "value_of_call": ("word", "w"), "value_of_chain": ("word", "w"), "nothing_of_call": ("void", "p"),
    "nothing_of_chain": ("void", "p"), "value_of_jump": ("word", "w"), "nothing_of_jump": ("void", "p"),
    "maybe_called": ("void", "pw"), "chosen_call": ("word", "pw"), "steps": ("word", "pw"), "walk": ("void", "pw"),
    "handed_on": ("word", "w"), "handed_over": ("void", "w"), "reserved": ("void", "pw"), "finished": ("void", "pw"),
    "stopped": ("never", "pw"), "only_stopped": ("never", "pw"), "value_or_stop": ("word", "pw"),
    "sum": ("word", "pw"), "larger": ("word", "ww"), "constant_result": ("word", "p"), "from_real": ("word", "d"), "seeded": ("word", "pw"),
    "add_to": ("void", "pw"), "fill": ("void", "pw"), "long_filled": ("long", "w"), "store_real": ("void", "Dd"), "scale": ("void", "Dd"),
    "real_after_call": ("double", "pd"), "real_loaded": ("double", "D"), "single_loaded": ("float", "F"),
    "real_constant": ("double", "p"), "real_of_call": ("double", "d"), "real_of_jump": ("double", "d"),
    "single_of_call": ("float", "f"), "larger_real": ("double", "dd"), "picked": ("double", "dd"), "stepped": ("double", "dw"),
    "widened": ("double", "f"),
    "narrowed": ("float", "d"), "real_checked": ("double", "pd"), "single_chosen": ("float", "ff"), "real_chosen": ("double", "dd"),
    "vector_loaded": ("vector", "V"), "vector_added": ("vector", "vv"), "vector_of_call": ("vector", "vv"), "vector_chosen": ("vector", "vv"),
    "vector_copied": ("void", "V"),
}
# The same for stack_check.c. Both compilers' orders of result and check are in it.
GUARDED = {
    "tail_sum": ("word", "ww"), "tail_same": ("pointer", "pw"), "tail_flag": ("word", "ww"), "tail_called": ("word", "w"),
    "tail_real": ("double", "d"), "tail_nothing": ("void", "pw"), "tail_nothing_called": ("void", "p"), "tail_large": ("word", "ww"),
    "guarded_value": ("word", "w"), "guarded_choice": ("word", "w"), "guarded_same": ("pointer", "pw"),
    "guarded_real": ("double", "wd"), "guarded_nothing": ("void", "pw"),
}
CHECKED_TARGETS = ("pe64", "pe32", "pe64_arm")
FUNCTIONS |= GUARDED
SOFT, STACK87, RISCV = ("arm", "thumb"), ("x86_32", "pe32"), ("riscv64", "riscv32")
NO_VECTORS = (*SOFT, *STACK87, *RISCV)
# RISC-V files are linked without a loader here, and the fixture has no such function for Windows.
NO_IMPORTS = (*RISCV, "pe64", "pe32", "pe64_arm")
# Not with --kept: `reserved` leaves one of its words where a result would be, and on ARM only the function that
# `real_checked` calls shows that a parameter comes in `d0`, where a path to the return leaves it.
NOT_KEPT = {"x86_64": ("reserved",), "pe64": ("reserved",), "armhf": ("real_checked",)}
HEADER = re.compile(r"(?m)^(\w+) (\w+)\((.*)\) \{$")


def accepted(target, level, name):
    """What the header may show for a function. A result that is only possible is shown: `void` would hide it."""
    truth = {"pointer": "word", "long": "word"}.get(FUNCTIONS[name][0], FUNCTIONS[name][0])
    if truth == "never":
        return {"void"}
    if truth == "word":
        # Code that never touches the register looks like code without a result.
        untouched = name == "same_first" and level != "O0" and target not in ("x86_64", "pe64", *STACK87)
        return {"word", "void"} if untouched else {"word"}
    if truth == "void":
        # The register also held an address, a counter or a value the function stored.
        # `handed_over` is the same code as `handed_on`.
        used = level == "O0" or target in STACK87 or name in ("fill", "handed_over", "vector_copied", "guarded_nothing") or (name == "store_real" and target in (*SOFT, *RISCV))
        if name == "tail_nothing":
            used = False  # Only the number that guards the frame is left in the register.
        return {"void", "word"} if used else {"void"}
    if target in SOFT:
        # The convention passes such values in integer registers. Without optimization this one lies in `s0` as well, where
        # a function that only its own file calls returns it.
        return {"word", truth} if level == "O0" and name == "single_of_call" else {"word"}
    if target in STACK87 and name == "real_constant":
        return {"float", "double"}  # The constant fits in four bytes, and the code is the same for both.
    return {truth}


def build(clang, fixture, target, level, directory):
    image = directory / f"{target}-{level}.{'dll' if target.startswith('pe') else 'so'}"
    base = [f"-Wl,--image-base={IMAGE_BASE:#x}"] if target in ("aarch64", "x86_64") else []
    run(clang, *TARGETS[target], *base, f"-{level}", "-ffreestanding", "-nostdlib", "-ffp-contract=off", "-w", fixture, "-o", image)
    return image


def guarded_functions(target):
    """The assembly is only there for the machines whose result register the check has to leave alone."""
    return [name for name in GUARDED if name.startswith("guarded_") or (target != "pe64_arm" and (name != "tail_large" or target == "pe64"))]


def build_guarded(clang, fixture, target, level, directory):
    """The image, and the addresses of the functions that have no name in it."""
    image, listing = directory / f"{target}-guarded_{level}.dll", directory / f"{target}-guarded_{level}.map"
    definition, library = directory / f"{image.stem}.def", directory / f"{image.stem}.lib"
    names = ["GetCurrentProcess@0", "TerminateProcess@8"] if target == "pe32" else ["GetCurrentProcess", "TerminateProcess"]
    definition.write_text("LIBRARY kernel32.dll\nEXPORTS\n" + "\n".join(names) + "\n", encoding="utf-8")
    run(clang.parent / "llvm-dlltool", "-m", {"pe64": "i386:x86-64", "pe32": "i386", "pe64_arm": "arm64"}[target], "-k", "-d", definition, "-l", library)
    base = [f"-Wl,/base:{IMAGE_BASE:#x}"] if target in EXECUTED else ["-Wl,/safeseh:no"] if target == "pe32" else []
    exports = [f"-Wl,/export:{name}" for name in guarded_functions(target) if name.startswith("tail_")]
    run(clang, *TARGETS[target], *base, *exports, f"-Wl,/map:{listing}", f"-{level}", "-ffreestanding", "-nostdlib", "-fno-builtin",
        "-ffp-contract=off", "-fstack-protector-all", "-w", fixture, library, "-o", image)
    return image, dict(re.findall(r"(?m)^ \w{4}:\w{8}\s+(\S+)\s+(\w{16})", listing.read_text(encoding="utf-8")))


def reports_of(tool, image, present):
    symbols = {}
    for line in run(tool, image, "functions").splitlines():
        if line.startswith("0x") and "@plt" not in line:
            address, name = line.split("\t")[:2]
            symbols[name.lstrip("_") if image.stem.startswith("pe32") else name] = address
    missing = sorted(set(present) - set(symbols))
    if missing:
        raise RuntimeError(f"{image.stem}: functions not discovered: {missing}")
    script = image.with_suffix(".txt")
    script.write_text("".join(f"decompile {symbols[name]}\n" for name in present), encoding="utf-8")
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, image, "--script", script))[1:]
    if len(reports) != len(present):
        raise RuntimeError(f"{image.stem}: expected {len(present)} reports, got {len(reports)}")
    listed = {}
    for entry, body in re.findall(r"(?m)^(0x[0-9a-f]+) .*\n((?:  .*\n)*)", run(tool, image, "prototypes")):
        listed[int(entry, 16)] = body
    return {name: (report, listed.get(int(symbols[name], 16), "")) for name, report in zip(present, reports)}


def unnamed_functions(tool, image, addresses):
    """C for the functions of the runtime. The check is the recovered one, so its argument has to be right."""
    check, probe, report = (f"sub_{int(addresses[name], 16):x}" for name in ("__security_check_cookie", "__chkstk", "__report_gsfailure"))
    text = run(tool, image, "decompile", "0x" + check[4:])
    # Where nothing calls the function that reports the failure, it is a part of the check.
    failed = "{ puts(\"the check failed\"); exit(9); }"
    return (f"void {report}(void) {failed}\nvoid TerminateProcess(void) {failed}\nvoid GetCurrentProcess(void) {{}}\n"
            f"uint64_t {probe}(void) {{ return 0xdeadbeef; }}\n" + text, [check, probe])


def ends(tool, image, level):
    """Ending the running process is the end of a function. Ending another one is not."""
    symbols = {name.lstrip("_"): address for address, name in (line.split("\t")[:2] for line in run(tool, image, "functions").splitlines() if line.startswith("0x"))}
    problems = []
    for name, never in (("ends_itself", True), ("ends_by_constant", True), ("ends_other", False)):
        text = run(tool, image, "decompile", symbols[name])
        shown = "the callee does not return" in text and "return" not in text.split("the callee does not return")[-1] and shown_result(text) == "void"
        # Unoptimized code hands the process over in memory.
        if shown != never and not (never and level == "O0"):
            problems.append(f"{image.stem} {name}: {'has to end the function' if never else 'has to come back'}\n{text}")
    return problems


def shown_result(report):
    header = HEADER.search(report)
    return "no header" if header is None else {"void": "void", "float": "float", "double": "double", "__uint128_t": "vector"}.get(header[1], "word")


def listed_result(body):
    """The same out of `prototypes`."""
    line = re.search(r"  result: (.*)", body)
    real = line and re.fullmatch(r"(\d+)-bit, (?:in the floating-point register|on the x87 stack)", line[1])
    if real:
        return {"32": "float", "64": "double"}.get(real[1], "vector")
    return "missing" if line is None else "void" if line[1].startswith("none") else "word"


# Both sides get equal memory. A result that points into it is compared as a distance.
HARNESS = """
static const uintptr_t words[] = {0, 1, 2, 3, 4, 5, 7, 8, 100, 0x7fffffff, 0x80000000u, 0xffffffffu, 0x123456789abcdef0u, ~(uintptr_t)0};
static const double reals[] = {0.0, 1.0, 1.5, 2.0, 3.5, -2.25, 1e10, 1e-3, -0.0, 4.0, 5.0, 6.0, 7.0, 8.0};
enum { COUNT = sizeof words / sizeof words[0] };
static uintptr_t memory[2][12] __attribute__((aligned(16)));
static void reset(unsigned kind) {
  for (unsigned side = 0; side < 2; ++side) for (unsigned i = 0; i < 12; ++i) {
    double real = i * 1.25 + 0.5; float single[2] = {i * 0.75f + 1, i * 2.5f};
    if (kind == 'D') memcpy(&memory[side][i], &real, 8); else if (kind == 'F') memcpy(&memory[side][i], single, 8); else memory[side][i] = i * 0x1111u + 5; } }
uint64_t op_undefined() { return 0xdeadbeefcafef00dull; }
static __uint128_t wide(vector v) { __uint128_t bits; memcpy(&bits, &v, 16); return bits; }
static vector lanes(__uint128_t bits) { vector v; memcpy(&v, &bits, 16); return v; }
static void fail(const char *name, unsigned i, unsigned j, __uint128_t x, __uint128_t y) {
  printf("%s(%u, %u): expected %llx:%llx, got %llx:%llx\\n", name, i, j, (unsigned long long)(x >> 64), (unsigned long long)x,
         (unsigned long long)(y >> 64), (unsigned long long)y); }
"""


def invocation(arch, name, report):
    """The two calls of one function. A header can list registers the source knows nothing about."""
    truth, kinds = FUNCTIONS[name]
    shown = [part.rsplit(" ", 1) for part in HEADER.search(report)[3].split(", ") if part != "void"]
    # AArch64 names the part of the register that holds the number.
    shown = [(kind, re.sub(r"^a_[sd](\d)$", r"a_q\1", register)) for kind, register in shown]
    registers, original, values = EXECUTED[arch][0].split(), [], {}
    for position, (kind, index) in enumerate(zip(kinds, "ij")):
        # Windows counts both kinds of registers together.
        n = position if arch == "pe64" else sum((other in "pDFVw") == (kind in "pDFVw") for other in kinds[:position])
        if kind in "pDFV":
            pointer = {"p": "word", "D": "double", "F": "float", "V": "vector"}[kind]
            original.append(f"({pointer} *)memory[0]")
            values[registers[n]] = "(uintptr_t)memory[1]"
        elif kind == "w":
            original.append(f"words[{index}]")
            values[registers[n]] = f"words[{index}]"
        else:
            value = {"d": f"reals[{index}]", "f": f"(float)reals[{index}]", "v": f"(vector){{(unsigned){index}, 2, 3, {index} * 77u}}"}[kind]
            original.append(value)
            register, real = f"{EXECUTED[arch][1]}{n}", {"d": "double", "f": "float"}.get(kind)
            # Another type than the one of the source gets the bits.
            values[register] = value if (real, register) in shown else {"d": "op_f64_bits", "f": "op_f32_bits", "v": "wide"}[kind] + f"({value})"
    return f"orig_{name}({', '.join(original)})", f"rec_{name}({', '.join(values.get(register, '0') for _, register in shown)})"


def execute(compiler, fixture, image, reports, directory, unnamed=("", ())):
    """Runs every recovered function next to the original one. What it calls is the original."""
    arch, stem = image.stem.rsplit("-", 1)[0], image.stem
    called = re.findall(r"(?m)^EXPORT (?:LAST_CALL )?[\w ]+?\W+(\w+)\(", fixture.read_text(encoding="utf-8"))
    externs = "".join(f"extern void {name}(void);\n" for name in (*called, *unnamed[1]))
    # The text shows a vector as a number of the same size. This machine passes that in other registers.
    vectors = [name for name in called if "v" in FUNCTIONS.get(name, ("", ""))[1]]
    adapters = "".join(f"__uint128_t bits_{name}(__uint128_t a, __uint128_t b) {{ return wide({name}(lanes(a), lanes(b))); }}\n" for name in vectors)
    declarations, checks, objects, problems = "", "", [], []
    for name, report in reports.items():
        original, recovered = invocation(arch, name, report)
        header = HEADER.search(report)
        source = directory / f"{stem}-{name}.c"
        # A large frame needs more than the stack a recovered function usually gets.
        body = recovered_unit(arch.replace("pe64", "x86_64"), name, report).replace("entry_stack[512]", "entry_stack[4096]").replace("entry_stack[384]", "entry_stack[3968]")
        # No pointer is set, so nothing is ever called through one.
        source.write_text(PRELUDE + "".join(f"#define {other} bits_{other}\n" for other in vectors if other != name) + externs +
                          f"#define op_trap __builtin_trap\n#define {name} rec_{name}\n" +
                          "static uint64_t call() { __builtin_trap(); }\n" + body, encoding="utf-8")
        try:
            run(compiler, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", "-c", source, "-o", source.with_suffix(".o"))
        except RuntimeError as error:
            problems.append(f"{stem} {name}: does not compile: {str(error)[-900:]}")
            continue
        objects.append((name, source.with_suffix(".o")))
        declarations += f"extern {header[1]} rec_{name}({header[3]});\n"
        truth, kinds = FUNCTIONS[name]
        bits = {"word": "(uintptr_t)({})", "long": "(uint64_t)({})", "double": "op_f64_bits({})", "float": "op_f32_bits({})", "vector": "wide({})", "pointer": "(uintptr_t)({}) - (uintptr_t)memory[{}]"}
        take = {"word": "{}", "pointer": "{} - (uintptr_t)memory[1]"}.get(truth, bits.get(truth, ""))
        if truth == "vector":
            take = "{}"
        compared = "" if truth == "void" else "x = " + bits[truth].format(original, 0) + "; y = " + take.format(recovered) + ";"
        checks += (f"static void check_{name}(void) {{ for (unsigned i = 0; i < COUNT; ++i) for (unsigned j = 0; j < COUNT; ++j) {{\n"
                   f"  __uint128_t x = 0, y = 0; reset('{kinds[0]}'); {compared or original + '; ' + recovered + ';'}\n"
                   f"  if (x != y || memcmp(memory[0], memory[1], sizeof memory[0])) {{ fail(\"{name}\", i, j, x, y); return; }} }} }}\n")
    harness = directory / f"{stem}-main.c"
    renamed = "".join(f"#define orig_{name} {name}\n" for name in reports)
    vector = "" if "vector_size" in fixture.read_text(encoding="utf-8") else "typedef unsigned vector __attribute__((vector_size(16)));\n"
    harness.write_text(PRELUDE + fixture.read_text(encoding="utf-8") + renamed + declarations + vector + HARNESS + adapters + checks + unnamed[0] + mapped_image(image) +
                       "int main(void) { map_image(); setvbuf(stdout, 0, _IONBF, 0);\n" +
                       "".join(f"  puts(\"BEGIN {n}\"); check_{n}(); puts(\"END {n}\");\n" for n, _ in objects) + "  return 0; }\n", encoding="utf-8")
    executable = directory / f"{stem}.out"
    run(compiler, "-std=gnu11", "-O1", "-w", "-ffp-contract=off", harness, *(path for _, path in objects), "-o", executable)
    result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=60, check=False)
    blocks = dict(re.findall(r"(?ms)^BEGIN (\w+)\n(.*?)^END \1$", result.stdout))
    for name, _ in objects:
        detail = blocks.get(name, f"stopped with {result.returncode}").strip()
        if detail:
            problems.append(f"{stem} {name}: {detail}\n{reports[name]}")
    return len(objects), problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool"); parser.add_argument("compiler"); parser.add_argument("clang", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--only")
    parser.add_argument("--kept", action="store_true", help="the callers know which registers a function leaves alone")
    args = parser.parse_args()
    targets, checked = [name for name in TARGETS if not args.kept or name not in STACK87], [name for name in CHECKED_TARGETS if not args.kept or name not in STACK87]
    if args.kept:
        for name in targets:
            TARGETS[name].extend(KEPT)
    with tempfile.TemporaryDirectory(prefix="mint-results-") as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)

        def one(job):
            target, level, guarded = job
            problems, executed, addresses = [], 0, {}
            fixture = args.fixture.with_name("stack_check.c") if guarded else args.fixture
            if guarded:
                image, addresses = build_guarded(args.clang, fixture, target, level, directory)
                present = guarded_functions(target)
                problems += ends(args.tool, image, level) if target != "pe64_arm" else []
            else:
                image = build(args.clang, fixture, target, level, directory)
                present = [name for name in FUNCTIONS if name not in GUARDED and ("vector" not in name or target not in NO_VECTORS) and
                           (name != "finished" or target not in NO_IMPORTS) and not (args.kept and name in NOT_KEPT.get(target, ()))]
            reports = reports_of(args.tool, image, present)
            for name, (report, body) in reports.items():
                truth, shown, listed = FUNCTIONS[name][0], shown_result(report), listed_result(body)
                if shown not in accepted(target, level, name):
                    problems.append(f"{target} {level} {name}: shown as {shown}, is {truth}")
                # Two registers of a 32-bit machine.
                if (truth == "long" or (truth == "double" and target in SOFT)) and HEADER.search(report)[1] != "uint64_t":
                    problems.append(f"{target} {level} {name}: shown as {HEADER.search(report)[1]}, is a value of eight bytes")
                # AArch64 images of Windows have no such list.
                if listed != shown and target != "pe64_arm":
                    problems.append(f"{target} {level} {name}: prototypes say {listed}, the header {shown}")
            if target in EXECUTED and (guarded or target != "pe64"):
                # The text of `handed_on` can say that the returned value is not known. Two runs of `seeded` have
                # another address of the frame.
                usable = {name: report for name, (report, _) in reports.items()
                          if FUNCTIONS[name][0] != "never" and name != "seeded" and (FUNCTIONS[name][0] == "void" or shown_result(report) != "void") and
                          (name != "handed_on" or "no proven ABI return value" not in report)}
                executed, wrong = execute(args.compiler, fixture, image, usable, directory, unnamed_functions(args.tool, image, addresses) if guarded else ("", ()))
                problems += wrong
            return executed, problems

        jobs = [(target, level, guarded) for guarded in (False, True) for target in (checked if guarded else targets) for level in LEVELS[args.kept:]
                if not args.only or args.only == f"{target}-{'guarded_' if guarded else ''}{level}"]
        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(one, jobs))
    problems = [problem for _, found in outcomes for problem in found]
    print(f"{len(jobs)} images, {sum(executed for executed, _ in outcomes)} recovered functions executed, {len(problems)} problems")
    for problem in problems[:12]:
        print(f"function results: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
