"""Functions that no symbol, call or unwind entry leads to, only their address (BLK-25).

A callback, a handler or the entry of a table is a function that the code or a word of the data names by its address.
The same source is linked for every container, its symbols are the truth, and an image without symbols is analyzed: the
test counts the functions that are found, missed and invented, and knows the few misses by name. Such a function has to
stay a candidate, its details have to say what names it, and its code has to be complete. The recovered code runs and does
what the source says. The labels of the computed gotos are shown, too, and only a list that something limits is called a
proof (BLK-27). A saved project, a patch that takes the address away and a patch that brings it back have to give the list
that a new analysis gives. For ARM the linker adds an unwind table that names every function, too. It only counts when
nothing else names one (BLK-46). The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from function_results_test import HEADER, LEVELS, TARGETS
from semantic_differential_test import IMAGE_BASE, PRELUDE, mapped_image, recovered_unit, run

NAMED = ("aarch64", "x86_64", "x86_32", "riscv64", "riscv32", "arm", "thumb", "pe64", "pe32", "pe64_arm")
EXPORTED = ("use", "perform", "expire", "dispatch", "interpret", "repeat", "noted", "length", "second", "chosen", "start")
CALLED = ("by_call", "by_chain_call", "by_last_call")
# What names the others: an instruction or a word of the data that the loader corrects. Only a label calls the last ones.
BY_CODE = ("by_argument", "by_store", "by_return", "by_choice_a", "by_choice_b", "by_field", "by_compare", "by_chain",
           "by_chain_argument", "by_chain_store", "by_tail", "by_switch", "by_count", "by_condition")
BY_DATA = ("by_table_a", "by_table_b", "by_table_end", "by_table_count", "by_table_condition", "by_jump_a", "by_jump_b", "by_jump_c")
BY_LABEL = ("by_label_call", "by_label_end", "by_label_switch", "by_label_behind")
EVIDENCE = {**dict.fromkeys(BY_CODE, ("address", "Named by: 0x")), **dict.fromkeys(BY_DATA, ("relocation", "Named by: 0x"))}
# The functions with a computed goto and the number of their labels.
GOTOS = {"interpret": 7, "repeat": 4}
# Missed functions. Unoptimized 32-bit x86 keeps the base of the image in the frame, where a call could change it, and it
# rounds the stack pointer. So neither the addresses nor the tables of the computed gotos are known.
LIMITS = {("x86_32", "O0"): {"by_argument", "by_choice_a", "by_choice_b", "by_compare", "by_chain", "by_chain_call", "by_chain_argument",
                             "by_chain_store", "by_tail", "by_switch", "by_count", "by_condition"}}
# Without optimization every way to the one jump has its own index.
UNPROVED = {(target, "O0") for target in NAMED}
# Where the recovered code runs: the registers it is written for, and the one with the argument.
EXECUTED = {"aarch64": ("aarch64", "a_x0"), "x86_64": ("x86_64", "a_rdi"), "pe64": ("x86_64", "a_rcx")}
PLAIN = re.compile(r"(?m)^HIDDEN int (by_\w+)\(int v\) \{ seen = v(?: \* (\d+))?; return v \+ (\d+); \}$")
# An instruction that does nothing.
NOP = {"aarch64": "1f 20 03 d5", "x86_64": "90", "x86_32": "90", "riscv64": "01 00", "arm": "00 f0 20 e3", "thumb": "00 bf", "pe64": "90", "pe32": "90"}


def build(clang, fixture, target, level, directory):
    """The image without symbols, and the address of every function in it."""
    windows = target.startswith("pe")
    stem = f"{target}-{level}"
    image, whole, listing = directory / f"{stem}.{'dll' if windows else 'so'}", directory / f"{stem}-symbols.so", directory / f"{stem}.map"
    # The linker makes shared RISC-V libraries only for a system that has them.
    flags = [*(flag.replace("-unknown-elf", "-linux-gnu") for flag in TARGETS[target]), f"-{level}", "-ffreestanding", "-fno-builtin",
             "-nostdlib", "-w", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-fno-exceptions"]
    if windows:
        run(clang, *flags, f"-Wl,/map:{listing}", fixture, "-o", image)
        found = re.findall(r"(?m)^ \w{4}:\w{8}\s+(\S+)\s+(\w{16})", listing.read_text(encoding="utf-8"))
        symbols = {name.removeprefix("_") if target == "pe32" else name: int(address, 16) for name, address in found}
    else:
        base = [f"-Wl,--image-base={IMAGE_BASE:#x}"] if target in EXECUTED else []
        run(clang, *flags, *base, "-fvisibility=hidden", fixture, "-o", whole)
        run(clang.parent / "llvm-strip", "--strip-all", whole, "-o", image)
        symbols = {name: int(address, 16) for address, name in re.findall(r"(?m)^(\w+) \w (\S+)$", run(clang.parent / "llvm-nm", whole))}
    mode = 1 if target == "thumb" else 0
    # The compiler can make a copy of a function for one of its arguments.
    names = [*EXPORTED, *CALLED, *BY_LABEL, *EVIDENCE, *(name for name in symbols if re.fullmatch(r"\w+\.specialized\.\d+", name))]
    return image, {name: symbols[name] & ~mode for name in names}, symbols["seen"]


def listed(text):
    rows = [line.split("\t") for line in text.splitlines() if line.startswith("0x")]
    return {int(address, 16): (origin, proof) for address, _, origin, proof in rows}


def compared(tool, image, truth, expected, directory):
    """The functions found, what is wrong with them, and what the details of each say."""
    functions = listed(run(tool, image, "functions"))
    missed = {name for name, address in truth.items() if address not in functions}
    invented = sorted(set(functions) - set(truth.values()))
    problems = [f"{name} is missing" for name in sorted(missed - expected)]
    problems += [f"{name} is found now, so it is no limit any more" for name in sorted(expected - missed)]
    problems += [f"{address:#x} is no function, but it is listed by {functions[address][0]}" for address in invented]
    # Where the labels of a jump are not known, the calls behind them are only a hint.
    known = CALLED if expected else (*CALLED, *BY_LABEL)
    why = {**EVIDENCE, **dict.fromkeys(BY_LABEL if expected else (), ("call-target", "Called from: 0x"))}
    names = [name for name in why if name not in missed]
    script = directory / f"{image.stem}-details.txt"
    script.write_text("".join(f"provenance {truth[name]:#x}\n" for name in names), encoding="utf-8")
    details = dict(zip(names, re.split(r"(?m)^(?=Function: )", run(tool, image, "--script", script))[1:]))
    for name in names:
        origin, evidence = why[name]
        if functions[truth[name]] != (origin, "candidate"):
            problems.append(f"{name} has to be a candidate by {origin}: {functions[truth[name]]}")
        if evidence not in details[name]:
            problems.append(f"{name}: the details do not say what names it\n{details[name]}")
        elif name in BY_CODE and int(re.search(r"Named by: (0x[0-9a-f]+)", details[name])[1], 16) < min(truth.values()):
            problems.append(f"{name}: the details name a table and not the instruction")
        if "Incomplete flow: no" not in details[name] and not (expected and name == "by_label_switch"):
            problems.append(f"{name}: a part of its code is not known")
    problems += [f"{name} is called: {functions[truth[name]]}" for name in known if name not in missed and functions[truth[name]] != ("call-target", "proven")]
    return len(truth) - len(missed), len(invented), problems, details


def computed_gotos(tool, image, job, truth, directory, *options):
    """The texts of the functions with a computed goto, and what is wrong with the labels in them."""
    script = directory / f"{image.stem}-gotos.txt"
    script.write_text("".join(f"decompile {truth[name]:#x}\n" for name in GOTOS), encoding="utf-8")
    texts = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, image, *options, "--script", script))[1:]
    problems, unknown = [], job in LIMITS
    for (name, labels), text in zip(GOTOS.items(), texts):
        switches, cases = len(re.findall(r"\bswitch \(", text)), len(re.findall(r"(?m)^ *case ", text))
        proved, open_ = "proven table indices" in text, "Unresolved indirect transfer" in text
        # The first one reduces a byte to its index, so the index has a limit. The table of the other one is too long.
        wanted = (0, False) if unknown else (labels, name == "interpret" and job not in UNPROVED)
        if not (cases == wanted[0] * switches and bool(switches) != unknown and proved == wanted[1] and open_ != wanted[1]):
            problems.append(f"{name}: {switches} switches with {cases} cases for {labels} labels, proved: {proved}, open: {open_}")
        if open_ and switches and "nothing proves that the jump has no other target" not in text:
            problems.append(f"{name} does not say that the list of labels is no proof")
    return texts, problems + ([] if len(texts) == len(GOTOS) else ["not every computed goto has a text"])


def execute(tool, compiler, fixture, target, image, truth, seen, directory):
    """Runs the recovered code of the simple functions: the result, and the value that each one stores."""
    arch, argument = EXECUTED[target]
    functions = PLAIN.findall(fixture.read_text(encoding="utf-8"))
    script, source = directory / f"{image.stem}-code.txt", directory / f"{image.stem}-code.c"
    script.write_text("".join(f"decompile {truth[name]:#x}\n" for name, _, _ in functions), encoding="utf-8")
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, image, "--script", script))[1:]
    checks = ""
    for (name, factor, term), report in zip(functions, reports):
        header = HEADER.search(report)
        given = ", ".join("(uint32_t)v" if part.split()[-1] == argument else "0" for part in header[3].split(", ") if part != "void")
        checks += (f"  for (unsigned n = 0; n < 5; ++n) {{ uint32_t v = values[n]; *seen = 1; uint32_t result = (uint32_t){header[2]}({given});\n"
                   f"    if (result != v + {term} || *seen != v * {factor or 1}) printf(\"{name}(%d) returns %d and stores %d\\n\", v, result, *seen); }}\n")
    source.write_text(PRELUDE + "#define op_trap __builtin_trap\n" + "\n".join(recovered_unit(arch, name, report) for (name, _, _), report in zip(functions, reports)) +
                      mapped_image(image) + f"int main(void) {{\n  static const uint32_t values[] = {{0, 1, 77, 0x7ffffff0, 0xfffffffd}};\n  map_image();\n"
                      f"  volatile uint32_t *seen = (volatile uint32_t *){seen:#x}ull;\n{checks}  return 0;\n}}\n", encoding="utf-8")
    run(compiler, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", source, "-o", source.with_suffix(".out"))
    result = subprocess.run([str(source.with_suffix(".out"))], capture_output=True, text=True, timeout=60, check=False)
    problems = result.stdout.splitlines() + ([f"the recovered code stopped with {result.returncode}"] if result.returncode else [])
    return len(reports), problems + ([] if len(reports) == len(functions) > 10 else [f"{len(reports)} reports for {len(functions)} functions"])


def saved(tool, image, target, truth, details, directory):
    """The list from a saved project, after a patch, after the patch is taken back and after it is patched back."""
    project, other, script = (directory / f"{image.stem}{end}" for end in (".mint", "-patched.mint", "-patch.txt"))
    patched = directory / f"{image.stem}-patched{image.suffix}"
    whole, problems = run(tool, image, "functions"), []
    texts, _ = computed_gotos(tool, image, (target, "O2"), truth, directory)
    for step in ("the new project", "the saved project"):
        if run(tool, image, "--project", project, "functions") != whole:
            problems.append(f"{step} has another list")
        if computed_gotos(tool, image, (target, "O2"), truth, directory, "--project", project)[0] != texts:
            problems.append(f"{step} shows the computed gotos in another way")
    if "mode=restored" not in run(tool, image, "--project", project, "summary"):
        problems.append("the saved analysis is not used")
    # Without the instruction that completes the address nothing leads to the function, except the unwind table of ARM.
    site = re.search(r"Named by: (0x[0-9a-f]+)", details["by_store"])[1]
    code = re.match(r"0x[0-9a-f]+\t((?:[0-9a-f]{2} )+)", run(tool, image, "listing", site))[1].split()
    nothing = NOP[target].split()
    nothing *= len(code) // len(nothing)

    def steps(file, own, *commands):
        script.write_text("".join(f"{command}\nrecovery\n" for command in commands), encoding="utf-8")
        return re.split(r"(?m)^recovery: .*\n", run(tool, file, "--project", own, "--allow-edits", "--script", script))[:-1]

    without = steps(image, project, f"edit {site} patch {' '.join(nothing)}", "functions", f"export-patched {patched}", "undo", "functions")
    if (truth["by_store"] in listed(without[1])) != (target in ("arm", "thumb")):
        problems.append(f"by_store is {'missing' if target in ('arm', 'thumb') else 'still there'} without the instruction at {site}")
    if without[1] != run(tool, patched, "functions"):
        problems.append("the patch and the patched file have different lists")
    if without[4] != whole:
        problems.append("another list after the patch is taken back")
    if steps(patched, other, "functions", f"edit {site} patch {' '.join(code)}", "functions")[2] != whole:
        problems.append("a patch that brings the address back does not bring the function back")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool"); parser.add_argument("compiler")
    parser.add_argument("clang", type=Path); parser.add_argument("fixture", type=Path)
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--only", default="")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mint-entries-") as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)

        def one(job):
            target, level = job
            found, invented, executed, truth = 0, 0, 0, {}
            try:
                image, truth, seen = build(args.clang, args.fixture, target, level, directory)
                found, invented, problems, details = compared(args.tool, image, truth, LIMITS.get(job, set()), directory)
                problems += computed_gotos(args.tool, image, job, truth, directory)[1]
                if target in EXECUTED and not problems:
                    executed, problems = execute(args.tool, args.compiler, args.fixture, target, image, truth, seen, directory)
                if level == "O2" and target in NOP and "by_store" in details:
                    problems += saved(args.tool, image, target, truth, details, directory)
            except (RuntimeError, SystemExit) as error:
                problems = [str(error)[-1500:]]
            return found, len(truth) - found, invented, executed, [f"{target}-{level} {problem}" for problem in problems]

        jobs = [(target, level) for target in NAMED for level in LEVELS if args.only in f"{target}-{level}"]
        with ThreadPoolExecutor(4) as pool:
            rows = list(pool.map(one, jobs))
    found, missed, invented, executed = (sum(row[column] for row in rows) for column in range(4))
    problems = [problem for row in rows for problem in row[4]]
    print(f"{len(rows)} images: {found} functions found, {missed} missed, {invented} invented, {executed} executed, {len(problems)} problems")
    for problem in problems[:20]:
        print(f"address entries: {problem}", file=sys.stderr)
    return bool(problems) or not rows


if __name__ == "__main__":
    sys.exit(main())
