"""Compares Mint's ABI model with the code Clang emits, for scalars and aggregates in every position (ABI-01).

Each probe takes some integer and floating arguments, one argument of the tested type and three more, and
returns one of them. The last f32 fills a gap among the VFP registers of AAPCS32. The analyzed ELF is only read; the interpreter runs the lifted function.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

# Mint type declaration, and the same type in C.
AGGREGATES = {
    "B3": ("struct{a:u8;b:u8;c:u8}", "struct { u8 a, b, c; }"),
    "S6": ("struct{a:u16;b:u16;c:u16}", "struct { u16 a, b, c; }"),
    "P8": ("struct{a:u32;b:u32}", "struct { u32 a, b; }"),
    "P12": ("struct{a:u32;b:u32;c:u32}", "struct { u32 a, b, c; }"),
    "P16": ("struct{a:u64;b:u64}", "struct { u64 a, b; }"),
    "W9": ("packed{a:u64;b:u8}", "struct __attribute__((packed)) { u64 a; u8 b; }"),
    "L24": ("struct{a:u64;b:u64;c:u64}", "struct { u64 a, b, c; }"),
    "F2": ("struct{a:f32;b:f32}", "struct { f32 a, b; }"),
    "F3": ("struct{a:f32;b:f32;c:f32}", "struct { f32 a, b, c; }"),
    "F4": ("struct{a:f32;b:f32;c:f32;d:f32}", "struct { f32 a, b, c, d; }"),
    "D1": ("struct{a:f64}", "struct { f64 a; }"),
    "D2": ("struct{a:f64;b:f64}", "struct { f64 a, b; }"),
    "D4": ("struct{a:f64;b:f64;c:f64;d:f64}", "struct { f64 a, b, c, d; }"),
    "MI": ("struct{a:u64;b:f64}", "struct { u64 a; f64 b; }"),
    "MF": ("struct{a:f64;b:u64}", "struct { f64 a; u64 b; }"),
    "HF": ("struct{a:f32;b:u32}", "struct { f32 a; u32 b; }"),
    "HB": ("struct{a:u8;b:f64}", "struct { u8 a; f64 b; }"),
    "A16": ("struct{a:u8[16]}", "struct { u8 a[16]; }"),
    "AF3": ("struct{a:f32[3]}", "struct { f32 a[3]; }"),
    "AI": ("struct{a:u32[2];b:f32[2]}", "struct { u32 a[2]; f32 b[2]; }"),
    "UN": ("union{a:u64;b:f64}", "union { u64 a; f64 b; }"),
    "UF": ("union{a:f32;b:f32[2]}", "union { f32 a; f32 b[2]; }"),
    "NE": ("struct{a:F2;b:F2}", "struct { F2 a, b; }"),
    "NM": ("struct{a:P8;b:F2}", "struct { P8 a; F2 b; }"),
}
SCALARS = {"u8": "u8", "i8": "i8", "u16": "u16", "i16": "i16", "u32": "u32", "i32": "i32", "u64": "u64", "f32": "f32", "f64": "f64", "u8*": "u8 *"}
SHAPES = [(ints, 0) for ints in range(10)] + [(0, floats) for floats in (1, 3, 5, 6, 7, 8, 9)] + [(2, 2), (3, 6), (6, 8), (7, 7), (8, 8), (9, 9)]
PRELUDE = ("typedef unsigned char u8; typedef signed char i8; typedef unsigned short u16; typedef short i16; typedef unsigned int u32; typedef int i32;\n"
           "typedef unsigned long long u64; typedef float f32; typedef double f64;\n")
# Convention -> compiler arguments and the attribute that selects it.
CONVENTIONS = {
    "sysv64": (["--target=x86_64-linux-gnu"], ""), "windows64": (["--target=x86_64-linux-gnu"], "__attribute__((ms_abi))"),
    "aapcs64": (["--target=aarch64-linux-gnu"], ""), "aapcs64-be": (["--target=aarch64_be-linux-gnu"], ""),
    "cdecl32": (["--target=i686-linux-gnu", "-malign-double"], ""), "stdcall32": (["--target=i686-linux-gnu", "-malign-double"], "__attribute__((stdcall))"),
    "aapcs32": (["--target=armv7a-linux-gnueabi", "-mfloat-abi=soft", "-marm"], ""), "aapcs32-thumb": (["--target=armv7a-linux-gnueabi", "-mfloat-abi=soft", "-mthumb"], ""),
    "aapcs32-vfp": (["--target=armv7a-linux-gnueabihf", "-mfloat-abi=hard", "-marm"], ""), "aapcs32-vfp-thumb": (["--target=armv7a-linux-gnueabihf", "-mfloat-abi=hard", "-mthumb"], ""),
    "riscv64d": (["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d"], ""), "riscv64": (["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64"], ""),
    "riscv32d": (["--target=riscv32-unknown-elf", "-march=rv32gc", "-mabi=ilp32d", "-mno-strict-align"], ""), "riscv32": (["--target=riscv32-unknown-elf", "-march=rv32gc", "-mabi=ilp32", "-mno-strict-align"], ""),
}
# Probes the model may refuse. A refusal is safe but is counted: neither more nor fewer are accepted.
X87 = "unsupported: x87 floating returns are not modeled in IR"
REFUSED = {(convention, level): {X87: 658, **({"calls a copy helper": 64} if level == "O0" else {})}
           for convention in ("cdecl32", "stdcall32") for level in ("O0", "O2")}
REFUSED["aapcs32", "O0"] = {"calls a copy helper": 46}
REFUSED["aapcs32-vfp", "O0"] = {"calls a copy helper": 23}


def probes(convention, attribute):
    model = convention.removesuffix("-thumb").removesuffix("-be")
    # Only these containers carry a flag for the convention.
    code, table = [PRELUDE], [f"C {model if model.startswith('riscv') or model == 'aapcs32-vfp' else '-'}"]
    for name, (declaration, text) in AGGREGATES.items():
        code.append(f"typedef {text} {name};\n")
        table.append(f"T {name}={declaration}")
    for type_name, text in {**SCALARS, **{name: name for name in AGGREGATES}}.items():
        for ints, floats in SHAPES:
            # Interleaved, so both register files advance independently.
            arguments = [kind for n in range(max(ints, floats)) for kind in (["u64"] if n < ints else []) + (["f64"] if n < floats else [])]
            tested = len(arguments)
            arguments += [type_name, "u32", "f64", "f32"]
            for index in range(tested, tested + 4):
                if index != tested and ints + floats not in (0, 1, 3, 5, 7, 12):
                    continue
                symbol = f"p_{type_name.replace('*', 'p')}_{ints}_{floats}_{index - tested}"
                returned = arguments[index]
                spelled = ", ".join(f"{SCALARS.get(kind, kind)} a{n}" for n, kind in enumerate(arguments))
                code.append(f"{attribute} {SCALARS.get(returned, returned)} {symbol}({spelled}) {{ return a{index}; }}\n")
                table.append(f"P {symbol}\t@{model} {returned}(" + ", ".join(f"{kind} a{n}" for n, kind in enumerate(arguments)) + f")\t{index}")
    return "".join(code), "\n".join(table) + "\n"


CHAIN = """typedef unsigned long long u64; typedef unsigned long word;
__attribute__((noinline)) word leaf(word a) { return a * 3; }
__attribute__((noinline)) word pair(word a, word b) { return a - b; }
word chain(word a) { return leaf(leaf(a)) + 1; }
word merge(word a, word b) { return pair(leaf(a), b) + a + b; }
word moved(word *p) { word old = *p; *p = 7; return leaf(old) + 1; }
"""
CHAIN_TARGETS = ("aarch64-linux-gnu", "x86_64-linux-gnu", "armv7a-linux-gnueabi", "riscv64-unknown-elf", "riscv32-unknown-elf")


def bodies(text):
    """Pseudo-C function name -> body."""
    return {found.group(1): found.group(2) for found in re.finditer(r"^\w[\w ]*?\b(\w+)\([^\n]*\) \{\n(.*?)^\}", text, re.M | re.S)}


def undeclared_calls(tool, clang, directory):
    """Without declarations: a call result passed on is used once, and nothing else reaches a call."""
    problems = []
    source = Path(directory) / "chain.c"
    source.write_text(CHAIN, encoding="utf-8")

    def text(target, *options):
        output = Path(directory) / f"chain-{target}.bin"
        built = subprocess.run([clang, f"--target={target}", "-O2", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-w", *options, source, "-o", output],
                               capture_output=True, text=True, timeout=60, check=False)
        if built.returncode:
            problems.append(f"{target}: {built.stderr[-600:]}")
            return ""
        return subprocess.run([tool, "--text", output], capture_output=True, text=True, timeout=60, check=False).stdout

    for target in CHAIN_TARGETS:
        found = bodies(text(target, "-shared", "-fPIC", "-Wl,-Bsymbolic", *(["-mfloat-abi=soft", "-marm"] if target.startswith("arm") else [])))
        for name in ("chain", "merge", "moved"):
            body = found.get(name, "")
            if not body or re.search(r"\bcall\(", body):
                problems.append(f"{target} {name}: {body or 'not found'}")
        chain = found.get("chain", "")
        # The parameter that is still in its register is the first argument, the first result is the second one.
        first = re.search(r"(\w+) = \(\((uint(?:32|64)_t)\(\*\)\(\2\)\)leaf\)\(a_\w+\);", chain)
        if chain.count("leaf)(") != 2 or not first or not re.search(rf"leaf\)\({first.group(1)}\);", chain):
            problems.append(f"{target} chain: the first result is not the second argument\n{chain}")
        moved = found.get("moved", "")
        loaded = re.search(r"(\w+) = \*[^\n]*;", moved)
        if not loaded or not re.search(rf"leaf\)\({loaded.group(1)}\b", moved) or moved.index(loaded.group(0)) > moved.index("0x7"):
            problems.append(f"{target} moved: the load does not stay before the store\n{moved}")
    output = text("x86_64-pc-windows-msvc", "-Wl,/entry:merge", "-Wl,/subsystem:console", "-Wl,/export:chain", "-Wl,/export:merge")
    merge = bodies(output).get("merge", "")
    # rcx and rdx carry the arguments; copies kept in rsi and rdi survive the calls.
    unknown = re.findall(r"(\w+) = op_undefined\(\);", merge)
    if not merge or "merge(uint64_t a_rcx, uint64_t a_rdx)" not in output or any(len(re.findall(rf"\b{name}\b", merge)) > 2 for name in unknown):
        problems.append(f"windows merge:\n{merge or output}")
    if "value, width and ABI slot agree" not in output:
        problems.append("windows: call inputs are not bound")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool"); parser.add_argument("clang")
    parser.add_argument("--only"); parser.add_argument("--verbose", action="store_true")
    arguments = parser.parse_args()

    def one(job):
        convention, level, directory = job
        target, attribute = CONVENTIONS[convention]
        code, table = probes(convention, attribute)
        stem = Path(directory) / f"{convention}-{level}"
        stem.with_suffix(".c").write_text(code, encoding="utf-8")
        stem.with_suffix(".txt").write_text(table, encoding="utf-8")
        built = subprocess.run([arguments.clang, *target, f"-{level}", "-ffreestanding", "-nostdlib", "-shared", "-fPIC", "-fuse-ld=lld", "-w", "-fno-stack-protector",
                                stem.with_suffix(".c"), "-Wl,--unresolved-symbols=ignore-all", "-o", stem.with_suffix(".so")], capture_output=True, text=True, timeout=120, check=False)
        if built.returncode:
            return convention, level, [f"wrong\tcompiler\t\t{built.stderr[-800:]}"]
        ran = subprocess.run([arguments.tool, stem.with_suffix(".so"), stem.with_suffix(".txt")], capture_output=True, text=True, timeout=240, check=False)
        return convention, level, [line for line in ran.stdout.splitlines() if line.split("\t")[0] in ("wrong", "refused", "passed")] or [f"wrong\ttool\t\t{ran.stderr[-400:]}"]

    failures = 0
    with tempfile.TemporaryDirectory(prefix="mint-abi-") as directory, ThreadPoolExecutor(4) as pool:
        jobs = [(convention, level, directory) for convention in CONVENTIONS for level in ("O0", "O2") if not arguments.only or convention.startswith(arguments.only)]
        for convention, level, lines in pool.map(one, jobs):
            rows = [line.split("\t") for line in lines]
            wrong = [row for row in rows if row[0] == "wrong"]
            refused = {row[2]: int(row[1]) for row in rows if row[0] == "refused"}
            passed = sum(int(row[1]) for row in rows if row[0] == "passed")
            print(f"{convention:14} {level}: {passed} probes agree, {len(wrong)} differ, {sum(refused.values())} refused")
            if not passed or refused != REFUSED.get((convention, level), {}):
                print(f"abi matrix: {convention} {level}: unexpected refusals {refused}", file=sys.stderr)
                failures += 1
            for row in wrong[:None if arguments.verbose else 12]:
                print(f"abi matrix: {convention} {level} {' '.join(row[1:])}", file=sys.stderr)
            failures += len(wrong)
        for problem in undeclared_calls(arguments.tool, arguments.clang, directory):
            print(f"abi matrix: undeclared {problem}", file=sys.stderr)
            failures += 1
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
