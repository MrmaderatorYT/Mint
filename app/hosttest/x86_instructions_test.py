"""Runs single x86 instructions on the processor, in the interpreter and as recovered C.

The cases are in fixtures/x86_instructions.txt. Each becomes one function that reads its operands from memory
and writes its results there. The same bytes run natively, lifted from an x86-64 and from an x86-32 file, and
as the text of the decompiler for both. All five have to leave the same memory behind.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

CASES = Path(__file__).resolve().parent / "fixtures/x86_instructions.txt"
SUPPORT = Path(__file__).resolve().parents[2] / "docs/user/mint_pseudo_c.h"
SKIPPED = 77  # The exit code that ctest shows as "skipped".
SLOT = 16  # Bytes for each operand and each result.
SLOTS = 3
# What a mark of a case asks of the processor, with an instruction that needs it.
FEATURES = {"bmi": "blsi eax, ecx", "bmi2": "rorx eax, ecx, 3", "adx": "adcx eax, ecx", "movbe": "movbe eax, dword ptr [rdi]", "cx16": "cmpxchg16b xmmword ptr [rdi]"}
# The upper halves after cmpxchg need a native processor as the reference.
UNTRANSLATED = "real"
WIDTHS = {"b": 1, "w": 2, "i": 4, "q": 8, "f": 4, "d": 8, "t": 10, "x": 16, "v": 16, "u": 16, "n": 16}
INTEGERS = {bits: [0, 1, 2, 7, (1 << (bits - 1)) - 1, 1 << (bits - 1), (1 << (bits - 1)) + 1, (1 << bits) - 1, (1 << bits) - 2,
                   0x5a96c3e1f00d1234b7 & ((1 << bits) - 1), 0x80402010080402 & ((1 << bits) - 1), 33 & ((1 << bits) - 1)] for bits in (8, 16, 32, 64)}
REAL = {name: sign << 79 | exponent << 64 | digits for name, sign, exponent, digits in (
    ("zero", 0, 0, 0), ("minus zero", 1, 0, 0), ("1", 0, 0x3fff, 1 << 63), ("-1.5", 1, 0x3fff, 3 << 62), ("pi", 0, 0x4000, 0xc90fdaa22168c235),
    ("0.1", 0, 0x3ffb, 0xcccccccccccccccd), ("-100.4999", 1, 0x4005, 0xc8fff2e48e8a71de), ("2.5", 0, 0x4000, 0xa << 60), ("-0.5", 1, 0x3ffe, 1 << 63),
    ("2^31", 0, 0x401e, 1 << 63), ("-2^31-0.6", 1, 0x401e, 0x8000000099999999), ("2^63", 0, 0x403e, 1 << 63), ("-2^63", 1, 0x403e, 1 << 63),
    ("32767.5", 0, 0x400d, 0xffff << 48), ("a float and a half", 0, 0x3fff, 0x8000008000000000), ("a double and a half", 0, 0x3fff, 0x8000000000000400),
    ("just above it", 0, 0x3fff, 0x8000000000000401), ("below every double", 0, 0x3bcb, 0xc << 60), ("smallest", 0, 0, 1), ("denormal", 1, 0, 0x7fffffffffffffff),
    ("largest", 0, 0x7ffe, (1 << 64) - 1), ("above every float", 1, 0x407f, 0x9 << 60), ("infinity", 0, 0x7fff, 1 << 63), ("-infinity", 1, 0x7fff, 1 << 63), ("nan", 0, 0x7fff, 3 << 62))}
VALUES = {
    "b": INTEGERS[8], "w": INTEGERS[16], "i": INTEGERS[32], "q": INTEGERS[64], "t": list(REAL.values()),
    "f": [0, 0x80000000, 0x3f800000, 0xbfc00000, 0x40490fdb, 0x3dcccccd, 0xc2c8fff3, 0x40200000, 0x4f000000, 0x5f000000, 1, 0x807fffff, 0x7f7fffff, 0x7f800000, 0xff800000, 0x7fc00000],
    "d": [0, 1 << 63, 0x3ff0000000000000, 0xbff8000000000000, 0x400921fb54442d18, 0x3fb999999999999a, 0xc0591ffe5c91d14e, 0x4004000000000000, 0x41e0000000000000, 0xc3e0000000000000,
          1, 0x800fffffffffffff, 0x7fefffffffffffff, 0x3e60000000000001, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000],
    "x": [0, (1 << 128) - 1, 0x0123456789abcdeffedcba9876543210, 0x80000000000000007fffffffffffffff, 1 << 64, 0xffffffff00000000ffffffff,
          0x7fff8000ffff00017f80ff01807f0100, 0x80008000800080007fff7fff7fff7fff, 0x5a96c3e1f00d1234b70f1e2d3c4b5a69],
}
# Vectors of four floats and of two doubles. Each number meets several others.
VALUES["v"] = [sum(VALUES["f"][(n + step) % len(VALUES["f"])] << (lane * 32) for lane, step in enumerate((0, 5, 9, 14))) for n in range(len(VALUES["f"]))]
VALUES["u"] = [sum(VALUES["d"][(n + step) % len(VALUES["d"])] << (lane * 64) for lane, step in enumerate((0, 7))) for n in range(len(VALUES["d"]))]
LANES = {"v": ("f", 4), "u": ("d", 2), "n": ("i", 4)}


def run(*command, check=True):
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=240, check=False)
    if check and result.returncode:
        raise SystemExit(f"{Path(str(command[0])).name}: exit {result.returncode}\n{result.stdout[-2500:]}{result.stderr[-2500:]}")
    return result.stdout


class Case:
    def __init__(self, line):
        self.name, inputs, self.code, outputs = (part.strip() for part in line.split("|"))
        self.name, *marks = self.name.split()
        self.wide = "64" in marks  # Needs the registers of 64-bit code.
        self.vague = "vague" in marks  # The interpreter meets bits that it does not know, although no result depends on them.
        self.open = "open" in marks  # The text says that a value is unknown.
        self.unknown = "unknown" in marks  # The result depends on bits that nobody knows here, and nobody may claim to.
        self.rounding = "rounding" in marks  # The function sets another rounding than the text shows, and that says so.
        self.needs = set(marks) & {*FEATURES, UNTRANSLATED}
        self.inputs, self.outputs = inputs.split(), outputs.split()
        assert len(self.inputs) <= SLOTS and len(self.outputs) <= SLOTS, line

    def text(self, wide, prefix=""):
        """The function in assembler. Its two arguments point at the operands and at the results."""
        source, target, scratch = ("rdi", "rsi", "rbx") if wide else ("edi", "esi", "ebx")
        code = re.sub(r"\bin\b", source, re.sub(r"\bout\b", target, self.code))
        lines = [part.strip() for part in code.split(";") if part.strip()]
        for register in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):  # `{ax}` is as wide as a pointer.
            lines = [line.replace("{" + register + "}", ("r" if wide else "e") + register) for line in lines]
        lines = [line.replace("{q}", "q" if wide else "d").replace("{word}", "8" if wide else "4") for line in lines]
        lines = [re.sub(r"\{(\w+)\}", lambda label: f"L{prefix}{self.name}_{label.group(1)}", line) for line in lines]
        # The caller finds nothing in eax: otherwise what is left there would be a result.
        enter, leave = [f"push {scratch}"], ["xor eax, eax", f"pop {scratch}", "ret"]
        if not wide:
            enter += ["push edi", "push esi", "mov edi, dword ptr [esp + 16]", "mov esi, dword ptr [esp + 20]"]
            leave = [leave[0], "pop esi", "pop edi", *leave[1:]]
        name = prefix + self.name
        return f".globl {name}\n.p2align 4\n{name}:\n" + "".join(f"  {line}\n" for line in enter + lines + leave)

    def vectors(self):
        tables = [VALUES[kind] for kind in self.inputs]
        if not tables:
            return [()]
        if len(tables) == 1:
            return [(value,) for value in tables[0]]
        pairs = [(a, b) for i, a in enumerate(tables[0]) for j, b in enumerate(tables[1]) if (i * 3 + j) % 4 == 0 or i == j]
        if len(tables) == 2:
            return pairs
        triples = [(*pair, tables[2][n * 5 % len(tables[2])]) for n, pair in enumerate(pairs)]
        # Published x86-64 observations, linked in the semantic suite (BLK-31).
        if self.name in ("cmpxchg_upper", "lock_cmpxchg_upper"):
            triples.append((0x1234567812345678, 0x12345678, 0x77777777))
        if self.name == "cmpxchg_registers":
            triples.append((0xaaaaaaaa00000001, 0xbbbbbbbb00000002, 3))
        if self.name in ("cmpxchg8b_upper", "lock_cmpxchg8b_upper"):
            # The generic triples only match with zero upper halves. Compare EDX:EAX
            # with memory once exactly, then with one bit different in each word.
            memory, rax, rdx = 0x1122334455667788, 0xaaaaaaaa55667788, 0xbbbbbbbb11223344
            triples += [(memory, rax, rdx), (memory, rax ^ 1, rdx), (memory, rax, rdx ^ 1)]
        return triples


def cases():
    lines = [line.split("#")[0].strip() for line in CASES.read_text(encoding="utf-8").splitlines()]
    return [Case(line) for line in lines if line]


def assembly(chosen, wide, prefix="", elf=True):
    names = "".join(f".type {case.name}, @function\n" for case in chosen) if elf else ""
    return ".intel_syntax noprefix\n.text\n" + names + "\n".join(case.text(wide, prefix) for case in chosen)


def cmpxchg_rows(chosen):
    """Independent 32-bit write rules. No translated instructions serve as a CPU reference."""
    def slots(values):
        return b"".join(value.to_bytes(SLOT, "little") for value in values).ljust(SLOT * SLOTS, b"\0")

    mask = 0xffffffff
    for case in chosen:
        for vector in case.vectors():
            if case.name in ("cmpxchg8b_upper", "lock_cmpxchg8b_upper"):
                memory, rax, rdx = vector
                equal = memory == (((rdx & mask) << 32) | (rax & mask))
                outputs = (0x600000005, rax, rdx) if equal else (memory, memory & mask, memory >> 32)
            elif case.name == "cmpxchg_self":
                outputs = (vector[1] & mask, 1)
            elif case.name in ("cmpxchg_registers", "cmpxchg_upper", "lock_cmpxchg_upper"):
                rax, dest, src = vector
                outputs = (rax, src & mask, 1) if (rax & mask) == (dest & mask) else (dest & mask, dest, 0)
            else:
                raise ValueError(f"missing cmpxchg model for {case.name}")
            data = slots(vector)
            yield f"{case.name} v p0 p{SLOT * SLOTS:x} = 0 {(data + slots(())).hex()} {(data + slots(outputs)).hex()}"


def runner(chosen, calls, setup="", portable=False):
    """C that runs every case on every vector and prints the memory before and after it."""
    size = SLOT * SLOTS * 2
    rows, table = [], []
    for index, case in enumerate(chosen):
        for vector in case.vectors():
            data = b"".join(value.to_bytes(WIDTHS[kind], "little").ljust(SLOT, b"\0") for kind, value in zip(case.inputs, vector))
            table.append("{" + str(index) + ', "' + "".join(f"\\x{byte:02x}" for byte in data) + '"}')
        rows.append(calls[index])
    # Only the x86 harness needs low addresses for 32-bit pointers and x87 / direction flag resets.
    storage = (f"  _Alignas(16) unsigned char m[{size}];\n" if portable else
               "  unsigned char *m = mmap((void *)0x50000000, 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);\n"
               "  if (m != (unsigned char *)0x50000000) { perror(\"mmap\"); return 1; }\n")
    init = "" if portable else '__asm__ volatile("fninit");'
    reset = "" if portable else '__asm__ volatile("fninit\\n\\tcld");'
    return ("#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <sys/mman.h>\n" + setup +
            f"static const struct {{ unsigned index; unsigned char data[{SLOT * SLOTS + 1}]; }} table[] = {{{', '.join(table)}}};\n"
            f"static const char *const names[] = {{{', '.join(chr(34) + case.name + chr(34) for case in chosen)}}};\n"
            "static void show(const unsigned char *m) { for (int n = 0; n < " + str(size) + "; ++n) printf(\"%02x\", m[n]); }\n"
            "int main(void) {\n" + storage +
            "  setvbuf(stdout, 0, _IOLBF, 1 << 16);\n"  # After a crash the last line tells how far it came.
            "  for (unsigned n = 0; n < sizeof table / sizeof *table; ++n) {\n"
            f"    memset(m, 0, {size}); memcpy(m, table[n].data, {SLOT * SLOTS});\n"
            f"    printf(\"%s v p0 p{SLOT * SLOTS:x} = 0 \", names[table[n].index]); show(m); {init}\n"
            f"    unsigned char *o = m + {SLOT * SLOTS};\n    switch (table[n].index) {{\n" +
            "".join(f"      case {index}: {call}; break;\n" for index, call in enumerate(rows)) +
            "    }\n    " + reset + " printf(\" \"); show(m); printf(\"\\n\");\n  }\n  return 0;\n}\n")


def is_nan(kind, value):
    exponent, digits = {"f": (8, 23), "d": (11, 52), "t": (15, 64)}[kind]
    fraction = value & ((1 << digits) - 1) if kind != "t" else value & ((1 << 63) - 1)
    return value >> digits & ((1 << exponent) - 1) == (1 << exponent) - 1 and fraction != 0


def results(case, line):
    """What the row says about each result. The bits of a NaN are not modelled."""
    after = bytes.fromhex(line.split()[-1])[SLOT * SLOTS:]
    values = [(kind, int.from_bytes(after[n * SLOT:n * SLOT + WIDTHS[kind]], "little")) for n, kind in enumerate(case.outputs)]
    parts = []
    for kind, value in values:
        lane, count = LANES.get(kind, (kind, 1))
        bits = WIDTHS[lane] * 8
        parts += [(lane, value >> (n * bits) & ((1 << bits) - 1)) for n in range(count)]
    return ["nan" if kind in "fdt" and is_nan(kind, value) else f"{value:#x}" for kind, value in parts]


def native_command(compiler):
    if platform.machine() in ("x86_64", "AMD64"):
        return [compiler]
    if sys.platform == "darwin" and subprocess.run(["arch", "-x86_64", "/usr/bin/true"], capture_output=True, check=False).returncode == 0:
        return [compiler, "-arch", "x86_64"]
    return None


def missing_features(native, directory, needed):
    """The marks whose instruction this processor does not run."""
    missing = set()
    for name, code in FEATURES.items():
        if name not in needed:
            continue
        source = directory / f"has-{name}.c"
        # Without the handler the system writes a report about a crash each time.
        source.write_text('#include <signal.h>\n#include <unistd.h>\nstatic void stop(int number) { _exit(1); }\nint main(void) { signal(SIGILL, stop); '
                          'static __attribute__((aligned(16))) char at[16]; __asm__ volatile("' + code.replace("rdi", "%0") +
                          '" : : "r"(at) : "rax", "rcx", "rdx", "rbx", "memory", "cc"); return 0; }', encoding="utf-8")
        run(*native, "-w", "-masm=intel", source, "-o", source.with_suffix(""))
        if subprocess.run([str(source.with_suffix(""))], capture_output=True, timeout=60, check=False).returncode != 0:
            missing.add(name)
    return missing


# Addresses stay below 4 GiB, and macOS keeps that range to itself unless the program says otherwise.
LOW = ["-Wl,-pagezero_size,0x4000"] if sys.platform == "darwin" else []


def recovered(tool, elf, chosen, wide, directory, portable=False):
    """The text of every case, and the ones that say of themselves that they are not complete."""
    listed = dict(line.split("\t")[1::-1] for line in run(tool, elf, "functions").splitlines() if line.startswith("0x"))
    script = directory / f"{elf.stem}.txt"
    script.write_text("".join(f"decompile {listed[case.name]}\n" for case in chosen), encoding="utf-8")
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, elf, "--project", directory / f"{elf.stem}.mint", "--script", script))[1:]
    assert len(reports) == len(chosen), (len(reports), len(chosen))
    units, incomplete = [], []
    pointer = "in_rsp" if wide else "in_esp"
    for case, report in zip(chosen, reports):
        status = re.match(r"/\* Decompilation status: ([\w-]+)", report).group(1)
        if case.rounding != ("sets another rounding of the x87" in report):
            incomplete.append(f"{case.name}: another rounding is {'not ' if case.rounding else ''}reported")
        elif case.unknown and "value is undefined" not in report:
            incomplete.append(f"{case.name}: the text claims to know the result")
        elif status != "complete" and not case.rounding and not ((case.open or case.unknown) and "value is undefined" in report):
            incomplete.append(f"{case.name}: {status}: {report.split(chr(10), 2)[1][:160]}")
        stack = ("    uint64_t scratch[2];\n    uintptr_t in_rsp = (uintptr_t)&scratch[1];" if portable
                 else rf"    \1 {pointer} = (\1)0x50008000;")
        report = re.sub(rf"(?m)^    (uint\w+_t) {pointer};$", stack, report)
        report = report.replace("    uint16_t in_fpcw;\n", "    uint16_t in_fpcw = 0x37f;\n")
        # What the caller has in the registers that a function saves is of no interest.
        report = re.sub(r"(?m)^    (uint\w+_t) (in_[er](?:bx|bp|si|di|ax|cx|dx));$", r"    \1 \2 = 0x5a5a;", report)
        units.append(re.sub(rf"\b{case.name}\b", f"text_{case.name}", report))
    return units, incomplete


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("execution"); parser.add_argument("tool"); parser.add_argument("compiler"); parser.add_argument("clang")
    parser.add_argument("--only", help="a pattern for the names of the cases")
    parser.add_argument("--require-native", action="store_true", default=os.getenv("MINT_X86_REQUIRE_NATIVE") == "1",
                        help="run only the cases marked real and fail if a native x86-64 processor is unavailable")
    parser.add_argument("--cmpxchg", action="store_true", help="check cmpxchg on every host, using a portable reference")
    parser.add_argument("--keep", type=Path)
    args = parser.parse_args()
    focused = args.require_native or args.cmpxchg
    chosen = [case for case in cases() if (not args.only or re.search(args.only, case.name))
              and (not focused or UNTRANSLATED in case.needs)]
    if not chosen:
        parser.error("no instruction cases match the selection")
    # Python itself may be running under Rosetta and report x86_64.
    translated = platform.machine() not in ("x86_64", "AMD64") or (
        sys.platform == "darwin" and "1" in run("sysctl", "-in", "hw.optional.arm64", "sysctl.proc_translated").split())
    if args.require_native and translated:
        parser.error("these cases require native x86-64 hardware")
    if translated and not focused:
        filtered = [case for case in chosen if UNTRANSLATED not in case.needs]
        if len(filtered) != len(chosen):
            print(f"{len(chosen) - len(filtered)} instructions not checked, native x86-64 hardware required")
        if not filtered:
            return SKIPPED
        chosen = filtered
    native = [args.compiler] if focused else native_command(args.compiler)
    if native is None:
        print("skipped: this computer does not run x86-64 code")
        return SKIPPED
    problems = []
    with tempfile.TemporaryDirectory(prefix="mint-x86-") as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        missing = missing_features(native, directory, {feature for case in chosen for feature in case.needs})
        left_out = [case for case in chosen if case.needs & missing]
        chosen = [case for case in chosen if not case.needs & missing]
        for name in sorted(missing):
            print(f"{sum(name in case.needs for case in left_out)} instructions not checked, this processor has no {name}")
        if left_out and focused:
            parser.error("required native cases cannot be skipped")
        if not chosen:
            return SKIPPED
        if focused and translated:
            print("Portable cmpxchg model, no hardware comparison")
            rows = list(cmpxchg_rows(chosen))
        else:
            underscore = "_" if sys.platform == "darwin" else ""
            (directory / "native.s").write_text(assembly(chosen, True, underscore, False), encoding="utf-8")
            declarations = "".join(f"void {case.name}(void *, void *);\n" for case in chosen)
            (directory / "native.c").write_text(runner(chosen, [f"{case.name}(m, o)" for case in chosen], declarations), encoding="utf-8")
            run(*native, "-O1", "-w", *LOW, directory / "native.c", directory / "native.s", "-o", directory / "native")
            rows = run(directory / "native").splitlines()
        (directory / "vectors.txt").write_text("\n".join(rows) + "\n", encoding="utf-8")
        by_name = {case.name: case for case in chosen}
        expected = [(row.split()[0], results(by_name[row.split()[0]], row)) for row in rows]
        count = {case.name: sum(name == case.name for name, _ in expected) for case in chosen}
        if focused and not translated:
            print(f"Native {sys.platform} {platform.machine()}: " + ", ".join(f"{name} ({n})" for name, n in count.items()))
            if rows != list(cmpxchg_rows(chosen)):
                problems.append("native cmpxchg results differ from the portable model")
            for case in chosen:
                if count[case.name] != len(case.vectors()):
                    raise SystemExit(f"{case.name}: incomplete native results")
        # Every target has its own answer to a number that does not fit an integer, and the operation has none.
        lanes = {kind: LANES.get(kind, (kind, 1))[0] for kind in WIDTHS}
        lowest = {case.name: {f"{1 << (WIDTHS[lanes[kind]] * 8 - 1):#x}" for kind in case.outputs if lanes[kind] in "wiq" and {lanes[kind] for kind in case.inputs} & set("fdt")} | {"nan"} for case in chosen}
        undefined = {case.name: count[case.name] if case.vague or case.unknown or case.rounding else sum(name == case.name and bool(lowest[name] & set(values)) for name, values in expected) for case in chosen}

        def one(wide):
            bits, found, mine = 64 if wide else 32, [], [case for case in chosen if wide or not case.wide]
            if not mine:
                return []
            source, elf = directory / f"x86_{bits}.s", directory / f"x86_{bits}.so"
            source.write_text(assembly(mine, wide), encoding="utf-8")
            target = "x86_64-linux-android28" if wide else "i686-linux-android28"
            run(args.clang, f"--target={target}", "-shared", "-nostdlib", "-fuse-ld=lld", source, "-o", elf)
            names = {case.name for case in mine}
            vectors = directory / f"vectors{bits}.txt"
            vectors.write_text("\n".join(row for row in rows if row.split()[0] in names) + "\n", encoding="utf-8")
            # In the interpreter.
            seen = set()
            for line in run(args.execution, elf, vectors, check=focused).splitlines():
                name, state, *rest = line.split("\t")
                if name not in names:
                    continue
                seen.add(name)
                unknown = int(rest[1]) if state == "equal" else count[name]
                if state == "equal" and int(rest[0]) + unknown != count[name]:
                    found.append(f"x86-{bits} {name}: incomplete interpreter results")
                if state not in ("equal", "unknown") or unknown > undefined[name] or (by_name[name].unknown and unknown != count[name]):
                    found.append(f"x86-{bits} {name}: {state} {' '.join(rest)}")
            found += [f"x86-{bits} {name}: no answer" for name in names - seen]
            # As text.
            (directory / f"x86_{bits}.mint").unlink(missing_ok=True)
            units, incomplete = recovered(args.tool, elf, mine, wide, directory, portable=focused)
            found += [f"x86-{bits} text of {line}" for line in incomplete]
            text = directory / f"text{bits}.c"
            text.write_text(SUPPORT.read_text(encoding="utf-8") + "\nuint64_t op_undefined() { return 0xdeadbeefcafef00dull; }\n" + "\n".join(units), encoding="utf-8")
            program = directory / f"text{bits}-main.c"
            program.write_text(runner(mine, [f"((void (*)(uintptr_t, uintptr_t))text_{case.name})((uintptr_t)m, (uintptr_t)o)" for case in mine],
                                      "".join(f"void text_{case.name}();\n" for case in mine), portable=focused), encoding="utf-8")
            low = [] if focused else LOW
            run(*native, "-std=gnu11", "-O1", "-w", "-ffp-contract=off", "-fno-strict-aliasing", *low, text, program, "-o", directory / f"text{bits}")
            answers = [row for row in run(directory / f"text{bits}").splitlines()]
            wanted = [row for row in expected if row[0] in names]
            different = {}
            for (name, values), row in zip(wanted, answers):
                got = results(by_name[name], row)
                if got != values and name not in different and not by_name[name].rounding and not by_name[name].unknown:
                    different[name] = f"x86-{bits} text of {name}: {row.split()[5][:SLOT * 2 * len(by_name[name].inputs)]} gives {got}, not {values}"
            if len(answers) != len(wanted):
                found.append(f"x86-{bits} text: {len(answers)} rows of {len(wanted)}")
            return found + list(different.values())

        with ThreadPoolExecutor(2) as pool:
            for found in pool.map(one, (True, False)):
                problems += found
    print(f"{len(chosen)} instructions on {len(expected)} operands, {len(problems)} problems")
    print("\n".join(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
