"""Compiles calls with known signatures and checks what Mint infers without declarations (ABI-03).

An inferred parameter, width or result that contradicts the source is an error. How much is found is compared
with MINIMUM, so a loss of precision is visible too. The images are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parent / "fixtures" / "signature_inference.c"
SHARED = ["-shared", "-fPIC", "-Wl,-Bsymbolic", "-Wl,--unresolved-symbols=ignore-all"]
WINDOWS = ["-shared", "-Wl,/noentry", "-Wl,/nodefaultlib", "-Wl,/force:unresolved"]
TARGETS = {
    "aarch64": ["--target=aarch64-linux-gnu", *SHARED], "aarch64_be": ["--target=aarch64_be-linux-gnu", *SHARED],
    "x86_64": ["--target=x86_64-linux-gnu", *SHARED], "x86_32": ["--target=i686-linux-gnu", "-msse2", *SHARED],
    "arm": ["--target=armv7a-linux-gnueabi", "-mcpu=cortex-a15", "-marm", *SHARED], "thumb": ["--target=armv7a-linux-gnueabi", "-mthumb", *SHARED],
    "riscv64": ["--target=riscv64-unknown-elf", "-march=rv64gc", "-mabi=lp64d", *SHARED], "riscv32": ["--target=riscv32-unknown-elf", "-march=rv32gc", "-mabi=ilp32d", *SHARED],
    "windows64": ["--target=x86_64-pc-windows-msvc", *WINDOWS],
}
LEVELS = ("O0", "O1", "O2", "Os")
WORD = {name: "u32" if name in ("x86_32", "arm", "thumb", "riscv32", "windows64") else "u64" for name in TARGETS}
TYPES = ["Pair=struct{first:WORD;second:WORD;}", "Point=struct{x:f32;y:f32;z:f32;}", "Large=struct{" + "".join(f"v{n}:WORD;" for n in range(6)) + "}"]
FUNCTIONS = {
    "twelve": "i32(" + ",".join(["i32"] * 12) + ")", "pointers": "WORD(void*,void*,void*)", "narrow": "i32(u8,u16,i32)",
    "stack_tail": "i32(" + ",".join(["WORD"] * 9) + ",void*)", "doubles": "f64(f64,f64)", "floats": "f32(f32,f32,f32)",
    "mixed": "f64(i32,f64,void*,f32)", "nine": "f64(" + ",".join(["f64"] * 9) + ")", "make_pair": "Pair(WORD,WORD)", "use_pair": "WORD(Pair,WORD)",
    "use_point": "f32(Point)", "make_large": "Large(WORD)", "no_result": "void(void*,i32)", "no_parameters": "i32()", "sum": "i32(i32,...)",
    "spilled": "i32(i32,WORD,void*)", "forwards": "WORD(void*,void*,void*)", "forwards_double": "f64(f64,f64)",
    "call_twelve": "i32(i32,i32)", "call_stack_tail": "i32(WORD,void*)", "call_narrow": "i32(void*,u64)", "call_doubles": "f64(f64,i32)",
    "call_floats": "f32(void*)", "call_mixed": "f64(i32,f64,void*)", "call_nine": "f64(f64)", "call_pair": "WORD(WORD)", "call_point": "f32(f32)",
    "call_large": "WORD(WORD)", "call_rest": "i32(void*)",
}
# Positions found, results explained by a caller, call inputs proved.
MINIMUM = {
    "aarch64": {"O0": (68, 12, 87), "O1": (83, 16, 94), "O2": (83, 17, 94), "Os": (83, 16, 94)},
    "aarch64_be": {"O0": (59, 12, 70), "O1": (83, 16, 94), "O2": (83, 17, 94), "Os": (83, 16, 94)},
    "x86_64": {"O0": (65, 12, 85), "O1": (81, 16, 88), "O2": (81, 16, 88), "Os": (81, 16, 88)},
    "x86_32": {"O0": (86, 6, 84), "O1": (86, 9, 85), "O2": (86, 9, 85), "Os": (86, 9, 85)},
    "arm": {"O0": (73, 12, 98), "O1": (96, 15, 108), "O2": (96, 15, 108), "Os": (96, 15, 108)},
    "thumb": {"O0": (70, 12, 92), "O1": (93, 15, 102), "O2": (93, 15, 102), "Os": (93, 15, 102)},
    "riscv64": {"O0": (62, 12, 111), "O1": (78, 16, 123), "O2": (78, 16, 123), "Os": (78, 16, 123)},
    "riscv32": {"O0": (61, 12, 110), "O1": (76, 16, 120), "O2": (76, 16, 120), "Os": (76, 16, 120)},
    "windows64": {"O0": (63, 12, 83), "O1": (80, 16, 90), "O2": (80, 16, 90), "Os": (80, 16, 90)},
}


def prototypes(target):
    declared = [f"T {body}" for body in TYPES]
    for name, text in FUNCTIONS.items():
        result, _, parameters = text.partition("(")
        if target == "x86_32" and result in ("f32", "f64"):
            result = "void"  # The x87 result is not modelled; the parameters are.
        parameters = [part if part == "..." else f"{part} a{n}" for n, part in enumerate(parameters[:-1].split(",")) if part]
        declared.append(f"F {name}\t{result}({', '.join(parameters)})")
    return "\n".join(declared).replace("WORD", WORD[target]) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool")
    parser.add_argument("clang")
    parser.add_argument("--only", default="")
    parser.add_argument("--verbose", action="store_true")
    arguments = parser.parse_args()
    problems = []
    with tempfile.TemporaryDirectory(prefix="mint-signatures-") as temporary:
        def one(job):
            target, level = job
            image, table = Path(temporary) / f"{target}-{level}.bin", Path(temporary) / f"{target}-{level}.txt"
            table.write_text(prototypes(target), encoding="utf-8")
            exports = [f"-Wl,/export:{name}" for name in FUNCTIONS] if target.startswith("windows") else []
            built = subprocess.run([arguments.clang, *TARGETS[target], *exports, f"-{level}", "-ffreestanding", "-nostdlib", "-fuse-ld=lld", "-w", SOURCE, "-o", image],
                                   capture_output=True, text=True, timeout=120, check=False)
            if built.returncode:
                return target, level, None, built.stderr[-800:]
            found = subprocess.run([arguments.tool, image, table], capture_output=True, text=True, timeout=120, check=False)
            return target, level, found.stdout, "\n".join(line for line in found.stderr.splitlines() if "MintCore" not in line) or (f"exit {found.returncode}" if found.returncode else "")

        jobs = [(target, level) for target in TARGETS for level in LEVELS if target.startswith(arguments.only)]
        with ThreadPoolExecutor(4) as pool:
            for target, level, output, error in pool.map(one, jobs):
                problems += [f"{target} {level}: {line}" for line in error.splitlines()]
                rows = [line.split() for line in (output or "").splitlines()]
                if not any(row[0] == "calls" for row in rows):
                    problems.append(f"{target} {level}: no report")
                    continue
                functions = [row for row in rows if row[0] not in ("calls", "open")]
                found, declared = sum(int(row[1]) for row in functions), sum(int(row[2]) for row in functions)
                results = sum(row[4] != "-" for row in functions)
                calls = next(row for row in rows if row[0] == "calls")
                print(f"{target:11} {level}: {found} of {declared} positions, {results} results, {calls[1]} of {calls[2]} call inputs proved")
                if arguments.verbose:
                    print(output)
                minimum = MINIMUM.get(target, {}).get(level)
                if minimum and any(have < least for have, least in zip((found, results, int(calls[1])), minimum)):
                    problems.append(f"{target} {level}: found {(found, results, int(calls[1]))}, at least {minimum} expected")
    for problem in problems:
        print(f"signature inference: {problem}", file=sys.stderr)
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
