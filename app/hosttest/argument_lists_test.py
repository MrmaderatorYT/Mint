#!/usr/bin/env python3
"""BLK-80: which functions take a list of arguments (`...`).

A function with an ellipsis saves the registers that can hold its unnamed arguments. Other functions
store some of the same registers, too: as a parameter that waits behind a call, and on Windows in the
room that every caller leaves for the first four. Compiled functions of both kinds are read here, and
their headers have to show `...` exactly where the source has it. The functions in HOME are written
the way the compiler of Microsoft writes them. The images are only read, never executed.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile

SOURCE = """
typedef __builtin_va_list va_list;
typedef float four __attribute__((vector_size(16)));
#ifdef _WIN32
#define OUT __declspec(dllexport)
#else
#define OUT __attribute__((visibility("default")))
#endif
#define APART __attribute__((noinline))
int _fltused, sink; double real;
APART void taker(void* at) { sink = *(int*)at; __asm__ volatile("" ::: "memory"); }
APART void reads(const char* text, va_list rest) { sink = __builtin_va_arg(rest, int); real = __builtin_va_arg(rest, double); }

OUT int list_first(const char* text, ...) { va_list rest; __builtin_va_start(rest, text); reads(text, rest); __builtin_va_end(rest); return *text; }
OUT int list_one(const char* text, int count, ...) { va_list rest; __builtin_va_start(rest, count); int x = __builtin_va_arg(rest, int); __builtin_va_end(rest); return x + count; }
OUT int list_sum(int count, ...) { va_list rest; __builtin_va_start(rest, count); int sum = 0; for (int n = 0; n < count; ++n) sum += __builtin_va_arg(rest, int); __builtin_va_end(rest); return sum; }
OUT int list_third(int a, int b, int c, ...) { va_list rest; __builtin_va_start(rest, c); int x = __builtin_va_arg(rest, int), y = __builtin_va_arg(rest, int); __builtin_va_end(rest); return x + y * a + b * c; }
OUT double list_real(int count, ...) { va_list rest; __builtin_va_start(rest, count); double sum = 0; for (int n = 0; n < count; ++n) sum += __builtin_va_arg(rest, double); __builtin_va_end(rest); return sum; }

OUT int four_words(int a, int b, int c, int d) { return a + b * c - d; }
OUT long long four_wide(long long a, long long b, long long c, long long d) { return a + b * c - d; }
OUT long long keeps_second(long long a, long long b, long long c, long long d) { taker(&b); return a + b * c - d; }
OUT long long keeps_last(long long a, long long b, long long c, long long d) { taker(&d); return a + b * c - d; }
OUT long long six_wait(long long a, long long b, long long c, long long d, long long e, long long f) { taker(&sink); return a * b + c * d + e * f; }
OUT long long eight_wait(long long a, long long b, long long c, long long d, long long e, long long f, long long g, long long h) { taker(&sink); return a * b + c * d + e * f + g * h; }
#ifndef _WIN32
OUT four last_waits(four a, four b, four c, four d, four e, four f, four g, four h) { taker(&sink); return h; }
OUT four two_wait(four a, four b, four c, four d, four e, four f, four g, four h) { taker(&sink); return g + h; }
OUT four all_wait(four a, four b, four c, four d, four e, four f, four g, four h) { taker(&sink); return a * b + c * d + e * f + g * h; }
OUT four both_wait(long long a, long long b, long long c, long long d, long long e, long long f, long long g, long long h, four i, four j, four k, four l, four m, four n, four o, four p) {
    taker(&sink); return p + (float)f + (float)h;
}
OUT double numbers_wait(double a, double b, double c, double d, double e, double f, double g, double h) { taker(&sink); return a * b + c * d + e * f + g * h; }
#endif
"""

HOME = """
    .text
    .macro begin name
    .globl \\name
    .def \\name; .scl 2; .type 32; .endef
\\name:
    .endm
    begin home_four            # Four parameters, two of them pointers. Without optimization all of them are stored.
    movq %r9, 0x20(%rsp)
    movq %r8, 0x18(%rsp)
    movl %edx, 0x10(%rsp)
    movl %ecx, 0x8(%rsp)
    movl 0x10(%rsp), %eax
    addl 0x8(%rsp), %eax
    addl 0x18(%rsp), %eax
    addl 0x20(%rsp), %eax
    retq
    begin home_unread          # The last one has no use.
    movq %r9, 0x20(%rsp)
    movl %r8d, 0x18(%rsp)
    movl %edx, 0x10(%rsp)
    movl %ecx, 0x8(%rsp)
    movl 0x10(%rsp), %eax
    addl 0x8(%rsp), %eax
    addl 0x18(%rsp), %eax
    retq
    begin home_waits           # Optimized code keeps one of them there behind a call.
    movq %r9, 0x20(%rsp)
    pushq %rbx
    subq $0x20, %rsp
    movq %rcx, %rbx
    movq %rdx, %rcx
    movq %r8, %rdx
    callq list_printer
    addq (%rbx), %rax
    addq 0x48(%rsp), %rax
    addq $0x20, %rsp
    popq %rbx
    retq
    begin home_address         # The address of the last one.
    movq %r9, 0x20(%rsp)
    movq %r8, 0x18(%rsp)
    movq %rdx, 0x10(%rsp)
    movq %rcx, 0x8(%rsp)
    subq $0x28, %rsp
    leaq 0x48(%rsp), %rdx
    movq 0x30(%rsp), %rcx
    callq list_printer
    addq 0x48(%rsp), %rax
    addq $0x28, %rsp
    retq
    begin list_home            # One name and a list.
    movq %r9, 0x20(%rsp)
    movq %r8, 0x18(%rsp)
    movq %rdx, 0x10(%rsp)
    subq $0x28, %rsp
    leaq 0x38(%rsp), %rdx
    callq list_printer
    addq $0x28, %rsp
    retq
    begin list_debug           # The same without optimization.
    movq %rcx, 0x8(%rsp)
    movq %rdx, 0x10(%rsp)
    movq %r8, 0x18(%rsp)
    movq %r9, 0x20(%rsp)
    subq $0x38, %rsp
    leaq 0x48(%rsp), %rax
    movq %rax, 0x20(%rsp)
    movq 0x20(%rsp), %rdx
    movq 0x40(%rsp), %rcx
    callq list_printer
    addq $0x38, %rsp
    retq
    .globl list_printer
list_printer:
    movq (%rdx), %rax
    addq (%rcx), %rax
    retq
"""
LINUX = ["-shared", "-fPIC", "-Wl,-Bsymbolic"]
WINDOWS = ["-shared", "-Wl,/noentry", "-Wl,/nodefaultlib"]
TARGETS = {"x86-64": ["--target=x86_64-linux-android30", *LINUX], "aarch64": ["--target=aarch64-linux-android30", *LINUX],
           "windows-x86-64": ["--target=x86_64-pc-windows-msvc", *WINDOWS], "windows-arm64": ["--target=aarch64-pc-windows-msvc", *WINDOWS]}
LEVELS = ("O0", "O1", "O2", "Os")


def headers(tool, image, names):
    """The header of each named function."""
    listed = subprocess.run([tool, image, "functions"], capture_output=True, text=True, timeout=120, check=True).stdout
    entries = {row[1]: row[0] for row in (line.split("\t") for line in listed.splitlines()) if len(row) > 1 and row[1] in names}
    script = image.with_suffix(".script")
    script.write_text("".join(f"decompile {address}\n" for address in entries.values()), encoding="utf-8")
    text = subprocess.run([tool, image, "--script", script], capture_output=True, text=True, timeout=120, check=True).stdout
    return dict(re.findall(r"(?m)^\w[\w ]*[ *](\w+)\((.*)\) \{$", text)), entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("clang")
    parser.add_argument("--only", default="", help="images whose name starts with this")
    arguments = parser.parse_args()
    problems, lists, others = [], 0, 0
    with tempfile.TemporaryDirectory(prefix="mint-lists-") as temporary:
        folder = Path(temporary)
        (folder / "lists.c").write_text(SOURCE, encoding="utf-8")
        (folder / "home.s").write_text(HOME, encoding="utf-8")

        def one(job):
            target, level = job
            image = folder / f"{target}-{level}.bin"
            source = folder / ("home.s" if level == "home" else "lists.c")
            names = re.findall(r"^    begin (\w+)", HOME, re.M) if level == "home" else re.findall(r"^OUT .*?\b(\w+)\(", SOURCE, re.M)
            if level != "home" and target.startswith("windows"):
                names = [name for name in names if name not in ("last_waits", "two_wait", "all_wait", "both_wait", "numbers_wait")]
            exports = [f"-Wl,/export:{name}" for name in names] if level == "home" else []
            options = [] if level == "home" else [f"-{level}", "-ffreestanding", "-fno-builtin", "-w"]
            built = subprocess.run([arguments.clang, *TARGETS[target], *exports, *options, "-nostdlib", "-fuse-ld=lld", source, "-o", image],
                                   capture_output=True, text=True, timeout=120, check=False)
            if built.returncode:
                return target, level, names, {}, {}, built.stderr[-600:]
            return target, level, names, *headers(arguments.tool, image, names), ""

        jobs = [(target, level) for target in TARGETS for level in LEVELS] + [("windows-x86-64", "home")]
        with ThreadPoolExecutor(4) as pool:
            for target, level, names, found, entries, error in pool.map(one, [job for job in jobs if "-".join(job).startswith(arguments.only)]):
                where = f"{target}-{level}"
                if error:
                    problems.append(f"{where}: {error}")
                    continue
                for name in names:
                    listed = name.startswith("list_")
                    lists += listed
                    others += not listed
                    if name not in found:
                        problems.append(f"{where}: {name} has no header{'' if name in entries else ' and is not listed'}")
                    elif found[name].endswith("...") != listed:
                        problems.append(f"{where}: {name}({found[name]})")
    for problem in problems:
        print(f"argument lists: {problem}", file=sys.stderr)
    print(f"argument lists: {lists} functions with a list and {others} without, {len(problems)} problems")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
