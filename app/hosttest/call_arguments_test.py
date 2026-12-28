"""The arguments of calls and the headers of functions that nobody declared (ABI-03).

On every target the shape of each call and of each header is compared with the source. On AArch64 and x86-64 the
recovered code runs as well: the callers against the original callees, and then all recovered functions together,
where a header that differs from the calls changes a result. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from jump_arguments_test import reports as project_reports
from semantic_differential_test import HELPERS, IMAGE_BASE, KEPT, PRELUDE, driver, mapped_image, recovered_unit, run

LEVELS = ("O0", "O1", "O2", "Os")
SHARED = ["-shared", "-fPIC", "-Wl,-Bsymbolic", "-Wl,--unresolved-symbols=ignore-all"]
# How a target passes a word, a 64-bit integer, a double and a float: "w" is one integer register or stack
# slot, "f" a floating-point register.
WIDE = {"w": "w", "W": "w", "d": "f", "f": "f"}
NARROW = {"w": "w", "W": "ww", "d": "ww", "f": "w"}
TARGETS = {
    "aarch64": (["--target=aarch64-linux-android28", *SHARED], WIDE), "x86_64": (["--target=x86_64-linux-android28", *SHARED], WIDE),
    "aarch64_be": (["--target=aarch64_be-linux-gnu", *SHARED], WIDE),
    "riscv64": (["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d", *SHARED], WIDE),
    "riscv32": (["--target=riscv32-unknown-elf", "-march=rv32gc", "-mabi=ilp32d", *SHARED], {"w": "w", "W": "ww", "d": "f", "f": "f"}),
    "arm": (["--target=armv7a-linux-androideabi28", "-marm", *SHARED], NARROW),
    "thumb": (["--target=armv7a-linux-androideabi28", "-mthumb", *SHARED], NARROW),
    "armhf": (["--target=armv7a-linux-gnueabihf", "-marm", "-mfpu=neon", "-mfloat-abi=hard", *SHARED], {"w": "w", "W": "ww", "d": "f", "f": "f"}),
    "x86_32": (["--target=i686-linux-android28", "-mstackrealign", *SHARED], NARROW),
}
ARM = ("arm", "thumb", "armhf")
EXECUTED = ("aarch64", "x86_64")
CALLEES = {
    "take1": "w", "take2": "ww", "take3": "www", "wide2": "WW", "wide_mixed": "wWw", "wide_last": "wwwW", "many": "W" * 10, "real1": "d", "real2": "dd",
    "real_mixed": "wdwdw", "single2": "fwf", "halved": "d", "relay": "www", "relay_twice": "www", "relay_real": "dd", "stop": "w",
    "jump3": "www", "jump_many": "W" * 10,
    "kept": "w", "kept_wide": "W", "low_byte": "w", "kept_real": "d", "relay_kept": "w", "handed_over": "ww",
    "checked": "ww", "scanned": "ww", "store_pair": "wdd", "store_singles": "wffff", "local3": "www", "local4": "wwww",
    "sum_ways": "ww", "swap_ways": "ww", "narrow_ways": "ww", "some_ways": "ww", "wide_ways": "WW", "real_ways": "dd",
    "add_one": "w", "add_value": "ww", "put_value": "www", "set_bits": "ww",
    "fill": "ww", "pushed": "www", "room": "w", "popped": "w", "called": "ww", "spilled": "w",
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
    "jumped": (U2, "word", ["jump3 . 51 ."]),
    "jumped_far": (U64, "wide", ["jump_many 61 . 62 . 63 64 65 66 . 67"]),
    "result_passed": (U2, "word", ["take1 .", "take2 . ."]),
    "in_loop": (U2, "word", ["take3 . . ."]),
    "behind_check": (U2, "word", ["checked . .", "checked . 11"]),
    "behind_hints": (U2, "word", ["take3 . . 19"]),
    "scans": (U2, "word", ["scanned . .", "scanned . 48"]),
    "to_local": (U2, "word", ["local3 . . 13", "local3 . 14 .", "local4 . . 15 .", "local4 16 . . 17"]),
    "passed_wide": (U64, "wide", ["wide2 . .", "wide_mixed . . 4", "wide_last . 8 . ."]),
    "on_the_stack": (U64, "wide", ["many . . 21 22 23 24 25 26 . ."]),
    "computed_for_stack": (U64, "wide", ["many 31 32 33 34 35 36 37 38 . ."]),
    "chosen_for_stack": (U64, "wide", ["many 31 32 33 34 35 36 37 38 39 ."]),
    "not_counted": (U64, "wide", []),
    "also_read": (U64, "wide", []),
    "unnamed_behind": (U2, "word", ["handed_over . .", "handed_over 27 ."]),
    "real_passed": (REAL, "f64", ["real2 . ."]),
    "real_swapped": (REAL, "f64", ["real2 . .", "real1 ."]),
    "real_joined": (REAL, "f64", ["real2 . ."]),
    "real_between": (REAL, "f64", ["real_mixed 31 . 32 . 33", "relay_real . ."]),
    "real_result": (REAL, "f64", ["halved .", "real2 . ."]),
    "real_single": ("uint32_t(float a, float b)", "f32", ["single2 . 34 ."]),
    "real_stored": (REAL, "f64", ["store_pair . . ."]),
    "singles_stored": ("uint32_t(float a, float b)", "f32", ["store_singles . . . . ."]),
    "singles_moved": ("uint32_t(float a, float b)", "f32", ["single2 . 5 ."]),
    "halves_joined": ("uint64_t(float a, float b)", "f32", ["real1 ."]),
    "halves_taken": ("uint32_t(double a, double b)", "f64", ["single2 . 6 ."]),
    "result_kept": (U2, "word", ["kept .", "low_byte .", "relay_kept ."]),
    "wide_kept": (U64, "wide", ["kept_wide ."]),
    "real_kept": (REAL, "f64", ["kept_real ."]),
    "on_all_ways": (U2, "word", ["sum_ways . 41", "swap_ways . .", "narrow_ways 42 .", "some_ways . 43"]),
    "wide_on_ways": (U64, "wide", ["wide_ways . 44", "wide_ways . ."]),
    "real_on_ways": (REAL, "f64", ["real_ways . ."]),
    "atomically": (U2, "word", ["add_one .", "add_value . .", "put_value . . .", "set_bits . 45"]),
    "waits": (U2, "word", ["pushed . . 28", "room .", "popped .", "called . .", "spilled ."]),
    "unknown_target": ("uint32_t(uint64_t fn, uint32_t* p, uint32_t v)", "callback", []),
    # What a function hands on is known from the function that gets it.
    "relay": ("uint32_t(uint32_t a, uint32_t b, uint32_t c)", None, ["take3 . . ."]),
    "relay_twice": ("uint32_t(uint32_t a, uint32_t b, uint32_t c)", None, ["relay . . ."]),
    "relay_real": (REAL, None, ["real2 . ."]),
    "jump3": ("uint32_t(uint32_t a, uint32_t b, uint32_t c)", None, ["take3 . . ."]),
    "jump_many": (f"uint64_t({', '.join(f'uint64_t {name}' for name in 'abcdefghij')})", None, ["many" + " ." * 10]),
    "handed_over": ("uint64_t(uint32_t a, uint32_t b)", None, []),
}
# Callers of functions that nobody knows: their parameters, and what each of their calls passes.
UNKNOWN = {
    "goes_on": ("wwww", ["www"]), "goes_outside": ("www", ["www"]), "read_again": ("www", ["ww"]), "of_object": ("ww", ["ww"]),
    "result_goes_on": ("www", ["w", "w"]), "real_goes_on": ("wdw", ["wd"]), "straight": ("www", ["www"]), "filled": ("w", ["wwww"]),
    "beside_single": ("www", ["www"]), "starts": ("ww", ["ww"]),
    "ends_going_on": ("wwww", ["www"]), "ends_with_object": ("ww", ["ww"]), "ends_with_pointer": ("www", ["ww"]),
    "ends_with_one_of": ("wwww", ["ww"]), "ends_with_result": ("ww", ["w", "ww"]),
}
IMPORTS = ("goes_outside", "straight", "filled", "beside_single")
ARM_PAIRS = ("untouched", "ends_untouched", "shared_word", "imported_words", "written_word", "target_is_word", "wide_pair")
PAIR_REASON = "r1 may be an argument. r2 and r3 may hold one 64-bit argument or two 32-bit arguments"
# Nothing reads one of the parameters here. Where it stays in its register, only the header can say that it may be there.
UNREAD = ("of_object", "real_goes_on", "straight")
KINDS = {"uint32_t": "w", "uint64_t": "W", "double": "d", "float": "f"}
# The parameters of every function in the source.
SOURCE = {**{name: "".join(KINDS[part.split()[0]] for part in prototype.split("(")[1].split(",")) for name, (prototype, *_) in CALLERS.items()
             if name != "unknown_target"}, "unknown_target": "www", "collect": "w", **CALLEES}
INFERRED = "Call signature is inferred from the code of the callee"
MORE = "A call can have more arguments than are shown"
OVERWRITTEN = "A register the call may overwrite is read afterwards"


def reasons_for(target, name, kept):
    """What the engine has to say about the calls it reconstructed, and what it may say besides."""
    # `kept`: two of the unnamed arguments wait in their registers while the same function runs before.
    required, possible = {INFERRED}, {MORE} if name in ("also_read", "real_kept", "handed_over") or (kept and name == "not_counted") else set()
    if name == "unknown_target":
        return {"Indirect call signature is unknown"}, {"Indirect call target unproven: unknown path, mutable memory, unsupported operation or invalid target", MORE}
    if target in ARM:
        # Half of a vector register is written behind the call. The other half stays in it, and nobody uses it.
        possible.add(OVERWRITTEN)
    if TARGETS[target][1] is not WIDE:
        if name == "not_counted" or (name == "also_read" and target == "x86_32"):
            required.add(MORE)  # The rest is on the stack.
        if name == "real_joined" and target in ARM:
            possible.add("Machine value is undefined or unmodeled")  # Exception flags of a comparison.
    return required, possible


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


def compare_calls(target, level, name, report, units):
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
        if any("op_undefined" in part or "op_abi_stack_argument" in part for part in shown):
            problems.append(f"{name}: an argument is unknown: {line}")
        if callee == "collect":
            # 32-bit x86 passes everything on the stack, so its code does not look different.
            if target != "x86_32" and types[1:] != ["..."]:
                problems.append(f"{name}: one parameter in front of the ellipsis expected: {line}")
            counted = units is WIDE and MORE not in report if name != "handed_over" else target != "x86_32"
            if counted and len(shown) - 1 != len(re.findall("[wud]", shown[0])):
                problems.append(f"{name}: an unnamed argument is missing or invented: {line}")
            continue
        if callee not in CALLEES or callee not in expected:
            continue
        kinds = CALLEES[callee]
        if level != "O0" and callee in LEFT_OUT.get(target, ()):
            seen.add(callee)  # What the caller writes for it is shown, and only that.
            continue
        if callee == "kept_real" and MORE in report and not types:
            seen.add(callee)  # Nothing in the callee says whether it is a float or a double.
            continue
        words, numbers = expected_shape(target, kinds)
        left = level != "O0" and target in UNTOUCHED.get(callee, ())
        if shape(types, units) != (words - left, numbers) or len(shown) != len(types):
            problems.append(f"{name}: {callee} takes {kinds}: {line}")
            continue
        seen.add(callee)
        # The integers among them, in their order. What is passed in memory shows no constant.
        if left or target == "x86_32" or any(units[kind] == "ww" for kind in kinds):
            continue
        integers = [part for part, kind in zip(shown, types) if kind not in ("double", "float")]
        rows = [[value for value, kind in zip(row, kinds) if units[kind] == "w"] for row in expected[callee]]
        if not any(all(value == "." or part[0] == "*" or part == f"{int(value):#x}" for part, value in zip(integers, row)) for row in rows):
            problems.append(f"{name}: {callee} gets other constants: {line}")
    for callee in expected.keys() - seen:
        problems.append(f"{target} {name}: no correct call of {callee}")
    return problems


HEADER = re.compile(r"(?m)^(\w+) (\w+)\(([^()]*)\) \{$")
LONGER = "This function can have more parameters than are shown."
# Optimized code that leaves a register alone does not tell that a parameter is in it: `low_byte` is only a return,
# and `real1` needs one word of its number. Whoever calls them goes on with what was there.
UNTOUCHED = {"low_byte": ("aarch64", "aarch64_be"), "real1": ("arm", "thumb")}
# An unnamed 64-bit argument leaves an odd register out here, and `b` stays in one.
LEFT_OUT = {"riscv32": ("handed_over", "unnamed_behind")}


# Not with --kept: the assembly behind `waits` writes a register and does not tell the compiler. For RISC-V clang forgets
# what a function writes that another one ends with a jump to. On ARM a number can wait beside the result in q0, and that
# is a known limit.
NOT_KEPT = {"arm": ("waits",), "thumb": ("waits",), "armhf": ("waits", "real_kept"), "riscv64": ("unnamed_behind",),
            "riscv32": ("unnamed_behind", "wide_on_ways")}


def compare_header(target, level, name, report):
    """Problems of the header one function is shown with."""
    header = HEADER.search(report)
    if not header or header[2] != name:
        return [f"{name}: no header"]
    parts = [part.strip() for part in header[3].split(",") if part.strip() != "void"]
    if name == "collect":
        # 32-bit x86 passes everything on the stack, so its code does not look different.
        return [] if target == "x86_32" or (len(parts) == 2 and parts[1] == "...") else [f"{name}: one parameter and an ellipsis expected: {header[0]}"]
    if "..." in parts:
        return [f"{name} takes {SOURCE[name]}: {header[0]}"]
    found, expected = shape([part.split()[0] for part in parts], TARGETS[target][1]), expected_shape(target, SOURCE[name])
    if level != "O0" and target in UNTOUCHED.get(name, ()):
        expected = (expected[0] - 1, expected[1])
    hidden = level != "O0" and name in LEFT_OUT.get(target, ())
    if hidden:
        expected = (1, 0)
    if found != expected or len({part.split()[1] for part in parts}) != len(parts):
        return [f"{name} takes {SOURCE[name]}: {header[0]}"]
    return [f"{name}: the header does not say that parameters are missing"] if hidden and LONGER not in report else []


def compare_unknown(target, name, report):
    """Problems of a function that calls something nobody knows. What its text leaves out, it has to announce."""
    units, (parameters, calls), problems = TARGETS[target][1], UNKNOWN[name], []

    def compare(what, types, kinds, remark):
        found, expected = shape(types, units), expected_shape(target, kinds)
        if found[0] > expected[0] or found[1] > expected[1]:
            problems.append(f"{name}: {what} takes {kinds}: {types}")
        elif found != expected and remark not in report:
            problems.append(f"{name}: {what} takes {kinds}, and nothing says that some are missing: {types}")

    header = HEADER.search(report)
    if not header or header[2] != name:
        return [f"{name}: no header"]
    compare("the function", [part.split()[0] for part in header[3].split(",") if part.strip() != "void"], parameters, LONGER)
    shown = [([part.strip() for part in match[2].split(",") if part.strip() not in ("", "void")], match[3]) for match in CALL.finditer(report)]
    if len(shown) != len(calls):
        return [*problems, f"{name}: {len(calls)} calls expected: {shown}"]
    for (types, callee), kinds in zip(shown, calls):
        compare(callee, types[1:] if callee == "call" else types, kinds, LONGER if name in UNREAD and target != "x86_32" else MORE)
    # On 32-bit x86 `ecx` holds a pointer here, and that can be an argument, too.
    if name == "starts" and target != "x86_32" and MORE in report:
        problems.append(f"{name}: both arguments are only loaded or calculated for the call")
    # Another file does not know which registers this one chooses for functions of its own.
    if target in ("arm", "thumb", "x86_32") and {"filled": LONGER, "beside_single": MORE}.get(name, "a remark") in report:
        problems.append(f"{name}: every register that another file can read holds an argument")
    return problems


def compare_pair(name, report):
    """An unknown ARM callee can take either four words or a word and a double word (BLK-100)."""
    calls = list(CALL.finditer(report))
    if len(calls) != 1:
        return [f"{name}: expected a single call"]
    call = calls[0]
    args = arguments_at(report, call.end())
    if call[3] == "call":
        args = args[1:]
    if not args or (name != "shared_word" and args[0] != "0x5"):
        return [f"{name}: missing first argument: {args}"]
    paired = args[1:] == ["op_abi_unpack_uint64_t(0x3e8, 0x7d0)"]
    separate = len(args) == 4 and "op_undefined" not in args[1] and args[2:] == ["0x3e8", "0x7d0"]
    if not (paired or separate) or (name == "written_word" and paired) or (name == "wide_pair" and separate):
        return [f"{name}: wrong arguments: {args}"]
    note = f"/* {PAIR_REASON}. */"
    previous = report[:call.start()].rsplit("\n", 2)[-2]
    reason = re.search(rf"partial: {re.escape(PAIR_REASON)} \(0x[0-9a-f]+\) \[analysis=abi .*action=review-prototype\]", report)
    if paired and (not reason or note not in previous):
        return [f"{name}: nothing at the call says that the two words can be separate"]
    if separate and PAIR_REASON in report:
        return [f"{name}: four separate words are unambiguous"]
    return []


def declared_pair(tool, image):
    """Either declaration resolves the same register layout, including after a project reopen."""
    symbols = dict(reversed(line.split("\t")[:2]) for line in run(tool, image, "functions").splitlines() if line.startswith("0x"))
    project = image.with_suffix(".mint")
    listed = {"imported_words": symbols["imported_words"]}
    for count, parameters in ((4, "uint32_t b, uint32_t c, uint32_t d"), (2, "uint64_t b")):
        edit = f"edit {symbols['outside4@plt']} prototype uint32_t(uint32_t a, {parameters})"
        for stage, edits in (("edited", [edit]), ("reopened", [])):
            report = project_reports(tool, image, listed, project, edits)["imported_words"]
            call = CALL.search(report)
            args = arguments_at(report, call.end()) if call else []
            expected = "a_r1" if count == 4 else "op_abi_unpack_uint64_t(0x3e8, 0x7d0)"
            if PAIR_REASON in report or len(args) != count or expected not in args[1]:
                return [f"{image.stem} {stage}: {count} declared arguments expected: {args}"]
    return []


def build(clang, fixture, target, level, directory, *options, suffix=""):
    image = directory / f"{target}-{level}{suffix}.so"
    base = [f"-Wl,--image-base={IMAGE_BASE:#x}"] if target in EXECUTED else []
    # Only the driver for Linux makes a shared library of a RISC-V program.
    flags = [flag.replace("-unknown-elf", "-linux-gnu") if suffix else flag for flag in TARGETS[target][0]]
    run(clang, *flags, *base, *options, f"-{level}", "-ffreestanding", "-nostdlib", "-ffp-contract=off", "-fuse-ld=lld", "-w", fixture, "-o", image)
    return image


def without_symbols(clang, fixture, target, level, directory):
    """The same code where only the callers have a name, and the image with all of the names."""
    whole = build(clang, fixture, target, level, directory, '-DCALLEE=__attribute__((noinline, visibility("hidden")))', suffix="-hidden")
    image = directory / f"{target}-{level}-stripped.so"
    run(Path(clang).parent / "llvm-strip", "--strip-all", whole, "-o", image)
    return image, whole


def reports_of(tool, image, declared, wanted, named=None):
    """The reports of the functions in `wanted`, with those of `declared` declared and nothing else. `named` is the same
    image with symbols."""
    symbols = dict(reversed(line.split("\t")[:2]) for line in run(tool, named or image, "functions").splitlines() if line.startswith("0x"))
    if named:
        found = {line.split("\t")[0] for line in run(tool, image, "functions").splitlines() if line.startswith("0x")}
        symbols = {name: address for name, address in symbols.items() if address in found}
    missing = sorted(set(wanted) - set(symbols))
    if missing:
        raise RuntimeError(f"{image.stem}: functions not discovered: {missing}")
    lines = [f"edit {symbols[name]} prototype {CALLERS[name][0]}" for name in CALLERS if name in declared]
    lines += [f"decompile {symbols[name]}" for name in wanted]
    script = image.with_suffix(".txt")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    project = image.with_suffix(".mint")
    project.unlink(missing_ok=True)
    output = run(tool, image, "--project", project, "--allow-edits", "--script", script)
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]
    if len(reports) != len(wanted):
        raise RuntimeError(f"{image.stem}: expected {len(wanted)} reports, got {len(reports)}")
    if named:
        names = {f"sub_{int(address, 16):x}": name for name, address in symbols.items()}
        reports = [re.sub(r"\bsub_[0-9a-f]+\b", lambda word: names.get(word[0], word[0]), report) for report in reports]
    return dict(zip(wanted, reports))


def reasons_of(report):
    return set(re.findall(r"(?m)^/\* (?:partial|unsupported|budget-exhausted|error): (.*?) \(0x[0-9a-f]+\)", report))


def execute(compiler, fixture, image, reports, directory, together=False):
    """Runs every recovered caller next to the original one. Both call the same callees. `together`: the recovered
    callers call the recovered callees, each with the header the engine wrote."""
    arch, stem = image.stem.rsplit("-", 1)[0], image.stem + ("-together" if together else "")
    names = [name for name, (_, kind, _) in CALLERS.items() if kind and name in reports]
    declarations = "".join(f"extern {p.split('(')[0]} rec_{n}({p.split('(', 1)[1]};\n" for n in names for p in [CALLERS[n][0]])
    objects, problems = [], []
    for name in reports if together else names:
        source = directory / f"{stem}-{name}.c"
        renamed = reports if together else (name,)
        others = [other for other in dict.fromkeys((*reports, *CALLEES, "collect") if together else (*CALLEES, "collect")) if other != name]
        source.write_text(PRELUDE + "".join(f"#define {other} rec_{other}\n" for other in renamed) + ("" if together else declarations) +
                          "".join(f"extern void {other}(void);\n" for other in others) + POINTER_CALL + recovered_unit(arch, name, reports[name]), encoding="utf-8")
        try:
            run(compiler, "-std=gnu11", "-O1", "-w", "-fno-strict-aliasing", "-c", source, "-o", source.with_suffix(".o"))
            objects.append((name, source.with_suffix(".o")))
        except RuntimeError as error:
            problems.append(f"{stem} {name}: does not compile: {str(error)[-900:]}")
    usable = [name for name, _ in objects if name in names]
    if together and problems:
        return 0, problems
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
    parser.add_argument("--kept", action="store_true", help="the callers know which registers a function leaves alone")
    args = parser.parse_args()
    if args.kept:
        del TARGETS["x86_32"]
        for flags, _ in TARGETS.values():
            flags.extend(KEPT)
    with tempfile.TemporaryDirectory(prefix="mint-arguments-") as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)

        def one(job):
            target, level = job
            image = build(args.clang, args.fixture, target, level, directory)
            problems, executed = [], 0
            # Nothing is declared here, as in a file somebody just opened.
            wanted = [name for name in dict.fromkeys((*CALLERS, *CALLEES, "collect", *UNKNOWN)) if not args.kept or name not in NOT_KEPT.get(target, ())]
            if target in ARM:
                wanted.extend(ARM_PAIRS)
            undeclared = reports_of(args.tool, image, (), wanted)
            # Most files have no symbols either. Then only the code shows where a function that ends with a jump is over.
            stripped, named = without_symbols(args.clang, args.fixture, target, level, directory)
            for label, reports in ((level, undeclared), (f"{level} stripped", reports_of(args.tool, stripped, (), wanted, named))):
                for name, report in reports.items():
                    if name in ARM_PAIRS:
                        problems += [f"{target} {label} {row}" for row in compare_pair(name, report)]
                        continue
                    if name in UNKNOWN:
                        # Without the driver for Linux a RISC-V program calls no function of another file.
                        if name not in IMPORTS or not target.startswith("riscv") or reports is not undeclared:
                            problems += [f"{target} {label} {row}" for row in compare_unknown(target, name, report)]
                        continue
                    problems += [f"{target} {label} {row}" for row in compare_header(target, level, name, report)]
                    if name not in CALLERS:
                        continue
                    problems += [f"{target} {label} {row}" for row in compare_calls(target, level, name, report, TARGETS[target][1])]
                    if name != "unknown_target" and "Inferred call signatures: " not in report:
                        problems.append(f"{target} {label} {name}: the report does not say that calls are inferred")
                    required, possible = reasons_for(target, name, args.kept)
                    found = reasons_of(report)
                    if found - required - possible or required - found:
                        problems.append(f"{target} {label} {name}: reasons {sorted(found)}")
            if target in ARM and level == "O2" and not args.kept:
                problems += declared_pair(args.tool, image)
            if target in EXECUTED:
                declared = reports_of(args.tool, image, CALLERS, CALLERS)
                # A call that says it is incomplete is not run.
                complete = {name: report for name, report in declared.items() if MORE not in report or name == "unknown_target"}
                executed, wrong = execute(args.compiler, args.fixture, image, complete, directory)
                problems += wrong
                # The variadic one needs the registers of its caller, and one calls a function that is given to it.
                usable = {name: report for name, report in undeclared.items() if MORE not in report and name not in ("collect", "unknown_target", *UNKNOWN)}
                again, wrong = execute(args.compiler, args.fixture, image, usable, directory, together=True)
                executed += again
                problems += wrong
            return executed, problems

        jobs = [(target, level) for target in TARGETS for level in LEVELS[args.kept:] if not args.only or args.only == f"{target}-{level}"]
        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(one, jobs))
    problems = [problem for _, found in outcomes for problem in found]
    print(f"{len(jobs)} images, {sum(executed for executed, _ in outcomes)} recovered callers executed, {len(problems)} problems")
    for problem in problems[:40]:
        print(f"call arguments: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
