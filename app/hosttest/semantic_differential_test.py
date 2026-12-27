"""Run Mint's pseudo-C for a hazard fixture against the original source (QA-06).

The analyzed ELF is only read. What runs is the repository's own C source and the
C that Mint recovered from its compiled form, both built for the host.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import struct
import subprocess
import tempfile

SUPPORT = Path(__file__).resolve().parents[2] / "docs/user/mint_pseudo_c.h"
ARCHES = ("aarch64", "x86_64")
LEVELS = ("O0", "O1", "O2", "O3", "Os")
WORD = ("0", "1", "2", "3", "5", "6", "7", "9", "10", "15", "20", "31", "100", "5000", "0x7f", "0x80", "0xff",
        "0x100", "0x7fff", "0x8000", "0x12345678", "0x7fffffff", "0x80000000", "0xfffffff9", "0xffffffff")
WIDE = WORD + ("0x100000000", "0x7fffffffffffffff", "0x8000000000000000", "0xfedcba9876543210", "0xffffffffffffffff")
U2 = "uint32_t(uint32_t a, uint32_t b)"
# name: (prototype, argument kind). "memory" and "callback" have their own drivers.
FUNCTIONS = {
    **{name: (U2, "word") for name in (
        "branch_phi", "short_circuit", "swap_phi", "loop_nested", "loop_exits", "switch_dense", "switch_sparse",
        "recurse", "mutual_even", "mutual_odd", "bit_counts", "rotates", "byte_order_word", "divide_word",
        "divide_narrow", "saturate", "bitfields", "string_length", "local_array", "constant_table", "collatz_max",
        "narrow_mix", "conditional_chain", "bit_mask_switch", "halve_until",
        "guarded_sum", "tail_target", "tail_other", "tail_leaf", "tail_framed", "joined_argument",
        "patched_xor")},
    **{name: ("uint64_t(uint64_t a, uint64_t b)", "wide") for name in (
        "bit_counts_wide", "byte_order", "wide_add", "wide_shift", "divide_wide", "bit_set", "wide_multiply", "rotate_phi", "entry_loop", "below_entry",
        "long_products", "long_signed_products", "long_halves", "long_narrows", "long_parts")},
    "wide_compare": ("uint32_t(uint64_t a, uint64_t b)", "wide"),
    "divide_constant": ("int64_t(int64_t a, int64_t b)", "wide"),
    "clamp": ("int32_t(int32_t a, int32_t b)", "word"),
    "signed_widths": ("int32_t(int32_t a, int32_t b)", "word"),
    "signed_wide": ("int64_t(int64_t a, int32_t b)", "wide"),
    "signed_divide": ("int32_t(int32_t a, int32_t b)", "word"),
    "compare_mix": ("uint32_t(int32_t a, uint32_t b)", "word"),
    "multiply_high": ("uint64_t(uint64_t a, uint64_t b)", "wide"),
    "many_arguments": ("uint64_t(" + ", ".join(f"uint64_t {c}" for c in "abcdefghij") + ")", "ten"),
    **{name: ("uint64_t(" + ", ".join(f"uint64_t {c}" for c in "abcdefghij") + ")", "ten")
       for name in ("stack_after_call", "stack_changed", "tail_stack_same", "tail_stack_moved")},
    "calls_many": ("uint64_t(uint64_t a, uint64_t b)", "wide"),
    "spill_across": ("uint64_t(uint64_t a, uint64_t b)", "wide"),
    "bump": ("void(uint64_t* p, uint64_t by)", "bump"),
    "change_word": ("void(uint32_t* p, uint32_t by)", "array"),
    "passed_on": ("int32_t(uint32_t a, uint32_t b)", "word"),
    "alias_words": ("uint32_t(uint32_t* p, uint32_t* q)", "memory"),
    "alias_bytes": ("uint32_t(uint32_t* p, uint8_t* q)", "memory"),
    "array_shift": ("void(uint32_t* p, uint32_t n)", "array"),
    "unknown_call": ("uint32_t(uint64_t fn, uint32_t* p, uint32_t v)", "callback"),
}
MEMORY = {
    "f32_axpy": "void(float* p, float* q, uint32_t n)", "f64_scale": "void(double* p, double* q, uint32_t n)",
    "f32_from_int": "void(float* p, int32_t* q, uint32_t n)", "f64_from_f32": "void(double* p, float* q, uint32_t n)",
    "sum_bytes": "uint32_t(uint8_t* p, uint8_t* q, uint32_t n)", "sum_words": "uint32_t(uint32_t* p, uint32_t* q, uint32_t n)",
    "sum_signed_halves": "int32_t(int16_t* p, int16_t* q, uint32_t n)", "sum_wide": "uint64_t(uint32_t* p, uint32_t* q, uint32_t n)",
    "max_bytes": "void(uint8_t* p, uint8_t* q, uint32_t n)", "min_words": "void(int32_t* p, int32_t* q, uint32_t n)",
    "select_words": "void(int32_t* p, int32_t* q, uint32_t n)", "narrow_halves": "void(uint8_t* p, uint16_t* q, uint32_t n)",
    "widen_bytes": "void(uint32_t* p, uint8_t* q, uint32_t n)", "shift_halves": "void(uint16_t* p, int16_t* q, uint32_t n)",
    "count_equal": "uint32_t(uint8_t* p, uint8_t* q, uint32_t n)", "copy_reverse": "void(uint32_t* p, uint32_t* q, uint32_t n)",
    "shuffle_words": "void(uint32_t* p, uint32_t* q, uint32_t n)", "shuffle_bytes": "void(uint8_t* p, uint8_t* q, uint32_t n)",
    "interleave_upper": "void(uint8_t* p, uint8_t* q, uint32_t n)", "f32_smallest": "void(float* p, float* q, uint32_t n)",
    "f32_masks": "void(float* p, float* q, uint32_t n)", "f32_floor_all": "void(float* p, float* q, uint32_t n)",
    "dot4": "float(float* p, float* q, uint32_t n)", "load_pair": "uint64_t(uint64_t* p, uint64_t* q, uint32_t n)",
}
FLOATING = {
    **{name: (f"{t}({t} a, {t} b)", "f32" if t == "float" else "f64") for name, t in (
        ("f32_arithmetic", "float"), ("f64_arithmetic", "double"), ("f32_divide", "float"), ("f64_divide", "double"),
        ("f64_negate", "double"), ("f32_negate", "float"), ("f32_root", "float"), ("f64_call", "double"), ("tail_f64", "double"), ("joined_f64", "double"), ("tail_f32", "float"), ("f32_smaller", "float"),
        ("f64_larger", "double"), ("f64_unless_less", "double"),
        ("f64_round_modes", "double"), ("f32_round_modes", "float"))},
    "f64_floor_to_i64": ("int64_t(double a, double b)", "f64"), "i64_fixed_point": ("double(int64_t a, int64_t b)", "wide"),
    "f64_to_fixed_point": ("int32_t(double a, double b)", "f64"),
    "f64_compare": ("uint32_t(double a, double b)", "f64"), "f32_branches": ("uint32_t(float a, float b)", "f32"),
    "f32_widen": ("double(float a, float b)", "f32"), "f64_narrow": ("float(double a, double b)", "f64"),
    "i32_to_f32": ("float(int32_t a, int32_t b)", "word"), "i64_to_f64": ("double(int64_t a, int64_t b)", "wide"),
    "f64_to_i32": ("int32_t(double a, double b)", "f64"),
    "f64_mixed": ("double(uint32_t i, double a, float b, uint64_t j)", "mixed"),
    **{name: (prototype, "buffers") for name, prototype in MEMORY.items()},
}
# The body of `constant_table` is overwritten with `return a ^ b;`, read back, and undone
# before every other report is taken. The patched text must behave as the new bytes do.
PATCHED = "constant_table"
PATCH = {"aarch64": "00 00 01 4a c0 03 5f d6", "x86_64": "89 f8 31 f0 c3"}
# What the engine may leave incomplete, with the reason it has to state. Anything else
# incomplete fails, and so does an entry that no longer applies.
ALLOWED_PARTIAL = {
    **{(f"{a}-{l}", "unknown_call"): "Indirect call signature is unknown" for a in ARCHES for l in LEVELS},
}
SUITES = {"semantic_differential": FUNCTIONS, "semantic_differential_fp": FLOATING}
F32 = ("0", "0x80000000", "0x3f800000", "0xbf800000", "0x7f800000", "0xff800000", "0x7fc00000", "0x00000001", "0x807fffff",
       "0x7f7fffff", "0x40490fdb", "0x3dcccccd", "0xc2f70000", "0x4b000001", "0x4f000000", "0x501502f9", "0x42ca0000")
F64 = ("0", "0x8000000000000000", "0x3ff0000000000000", "0xbff0000000000000", "0x7ff0000000000000", "0xfff0000000000000",
       "0x7ff8000000000000", "1", "0x800fffffffffffff", "0x7fefffffffffffff", "0x400921fb54442d18", "0x3fb999999999999a",
       "0xc05edd2f1a9fbe77", "0x41dfffffffc00000", "0xc1e0000000000000", "0x43e0000000000000", "0x36a0000000000001")
# Functions no tested input reaches; a recovered body that calls one fails.
UNREACHED = {"stop_here": "void(uint32_t code)"}
# An entry-stack register is an ABI input of the machine code. Give it real memory.
STACK = {"aarch64": ("in_sp",), "x86_64": ("in_rsp",)}
# The image is linked where the harness can map its data at the same address, so that
# recovered reads of constant tables read the real bytes. Nothing there is executable.
IMAGE_BASE = 0x10000000000
# The mutually recursive pair needs a bounded depth argument in the native oracle.
SMALL_FIRST = {"mutual_even", "mutual_odd"}


# A caller leaves values in the registers that a function of its file does not write. GCC does so at -O2 on its own, clang
# has to be asked to, and cannot do it for 32-bit x86.
KEPT = ("-mllvm", "-enable-ipra")


def run(*command, **options):
    result = subprocess.run([str(c) for c in command], capture_output=True, text=True, timeout=60, check=False, **options)
    if result.returncode:
        raise RuntimeError(f"{Path(str(command[0])).name}: exit {result.returncode}\n{result.stdout[-1500:]}{result.stderr[-3000:]}")
    return result.stdout


def mapped_image(binary):
    """C that maps the segments of an ELF file, or the sections of a PE32+ one, as plain data at their linked address."""
    data = binary.read_bytes()
    parts = []  # Address and size in memory, offset and size in the file.
    if data[:2] == b"MZ":
        header = struct.unpack_from("<I", data, 0x3c)[0]
        count, optional = struct.unpack_from("<H", data, header + 6)[0], struct.unpack_from("<H", data, header + 20)[0]
        base = struct.unpack_from("<Q", data, header + 48)[0]
        for index in range(count):
            memory, address, length, start = struct.unpack_from("<IIII", data, header + 32 + optional + index * 40)
            parts.append((base + address, memory, start, min(length, memory)))
    elif data[4] == 1:
        offset, size, count = struct.unpack_from("<I", data, 28)[0], *struct.unpack_from("<HH", data, 42)
        for index in range(count):
            kind, start, address, _, length, memory = struct.unpack_from("<IIIIII", data, offset + index * size)
            if kind == 1:
                parts.append((address, memory, start, length))
    else:
        offset, size, count = struct.unpack_from("<Q", data, 32)[0], *struct.unpack_from("<HH", data, 54)
        for index in range(count):
            kind, _, start, address, _, length, memory, _ = struct.unpack_from("<IIQQQQQQ", data, offset + index * size)
            if kind == 1:
                parts.append((address, memory, start, length))
    low, high = min(part[0] for part in parts), max(part[0] + part[1] for part in parts)
    lines = [f"  if (pread(f, (void *){address:#x}ull, {length}, {start}) != {length}) exit(8);\n" for address, _, start, length in parts]
    page = 0x4000
    low, high = low // page * page, (high + page - 1) // page * page
    return ("#include <fcntl.h>\n#include <sys/mman.h>\n#include <sys/wait.h>\n#include <unistd.h>\nstatic void map_image(void) {\n"
            f"  int f = open(\"{binary}\", O_RDONLY); void *at = (void *){low:#x}ull;\n"
            f"  if (f < 0 || mmap(at, {high - low:#x}, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) != at) exit(8);\n"
            + "".join(lines) + "  close(f);\n}\n")


def driver(name, prototype, kind):
    call = f"check_{name}"
    signature = re.match(r"([\w]+)\((.*)\)", prototype)
    result = signature.group(1)
    if kind in ("f32", "f64") or (kind in ("word", "wide") and result in ("float", "double")):
        values = {"f32": F32, "f64": F64, "word": WORD, "wide": WIDE}[kind]
        bits, load = ("uint32_t", "op_bits_f32") if kind == "f32" else ("uint64_t", "op_bits_f64") if kind == "f64" else ("uint64_t", "")
        return (f"static void {call}(void) {{ static const {bits} v[] = {{{', '.join(v + 'ull' for v in values)}}};\n"
                f"  for (unsigned i = 0; i < {len(values)}; ++i) for (unsigned j = 0; j < {len(values)}; ++j) {{\n"
                f"    uint64_t x = same_bits(orig_{name}({load}(v[i]), {load}(v[j]))), y = same_bits(rec_{name}({load}(v[i]), {load}(v[j])));\n"
                f"    if (x != y) {{ fail(\"{name}\", v[i], v[j], x, y); return; }} }} }}\n")
    if kind == "mixed":
        return (f"static void {call}(void) {{ static const uint64_t v[] = {{{', '.join(v + 'ull' for v in F64)}}};\n"
                f"  for (unsigned i = 0; i < {len(F64) ** 2}; ++i) {{ double a = op_bits_f64(v[i % {len(F64)}]); float b = (float)op_bits_f64(v[i / {len(F64)}]);\n"
                f"    uint64_t x = same_bits(orig_{name}(i, a, b, i * 7ull)), y = same_bits(rec_{name}(i, a, b, i * 7ull));\n"
                f"    if (x != y) {{ fail(\"{name}\", i, 0, x, y); return; }} }} }}\n")
    if kind == "buffers":
        types = [a.strip().rsplit(" ", 1)[0] for a in signature.group(2).split(",")]
        def invoke(side, at):
            text = f"{side}_{name}(({types[0]})m[{at}], ({types[1]})(m[{at}] + 80), n)"
            return f"{'x' if at == 0 else 'y'} = same_bits({text});" if result != "void" else text + ";"
        fill = "op_f32_bits((float)((int)(random_word() % 2001) - 1000) / 7.0f)" if types[0] == "float*" and types[1] == "float*" else (
            "random_word() & 0x3fffffffu" if "float*" in types or "double*" in types else "random_word() & (r & 1 ? 0xffffffffu : 0x0f0f0f0fu)")
        return (f"static void {call}(void) {{ static _Alignas(16) uint32_t m[2][160];\n"
                f"  for (unsigned r = 0; r < 24; ++r) for (uint32_t n = 0; n < 64; ++n) {{ uint64_t x = 0, y = 0;\n"
                f"    for (unsigned i = 0; i < 160; ++i) m[0][i] = m[1][i] = {fill};\n"
                f"    if (r & 2) for (unsigned i = 0; i < 80; i += 3) m[0][i + 80] = m[1][i + 80] = m[0][i];\n"
                f"    {invoke('orig', 0)} {invoke('rec', 1)}\n"
                f"    if (x != y || memcmp(m[0], m[1], sizeof m[0])) {{ fail(\"{name}\", n, r, x, y); return; }} }} }}\n")
    if kind in ("word", "wide"):
        values = WIDE if kind == "wide" else WORD
        if name in SMALL_FIRST:
            values = ("0", "1", "2", "3", "7", "20", "30", "31")
        array = ", ".join(f"{v}ull" for v in values)
        return (f"static void {call}(void) {{ static const uint64_t v[] = {{{array}}};\n"
                f"  for (unsigned i = 0; i < {len(values)}; ++i) for (unsigned j = 0; j < {len(values)}; ++j) {{\n"
                f"    uint64_t x = (uint64_t)orig_{name}(v[i], v[j]), y = (uint64_t)rec_{name}(v[i], v[j]);\n"
                f"    if (x != y) {{ fail(\"{name}\", v[i], v[j], x, y); return; }} }} }}\n")
    if kind == "ten":
        arguments = ", ".join(f"r * {3 + 2 * i}ull + {i}" for i in range(10))
        return (f"static void {call}(void) {{ for (uint64_t n = 0, r = 1; n < 50; ++n, r = r * 0x9e3779b97f4a7c15ull + 1) {{\n"
                f"  uint64_t x = orig_{name}({arguments}), y = rec_{name}({arguments});\n"
                f"  if (x != y) {{ fail(\"{name}\", n, r, x, y); return; }} }} }}\n")
    if kind == "memory":
        second = signature.group(2).split(",")[1].rsplit(" ", 1)[0].strip()
        return (f"static void {call}(void) {{ for (unsigned o = 0; o < 4; ++o) {{ uint32_t m[2][4] = {{{{9,8,7,6}},{{9,8,7,6}}}};\n"
                f"  uint64_t x = orig_{name}(&m[0][1], ({second})&m[0][o]), y = rec_{name}(&m[1][1], ({second})&m[1][o]);\n"
                f"  if (x != y || memcmp(m[0], m[1], 16)) {{ fail(\"{name}\", o, 0, x, y); return; }} }} }}\n")
    if kind == "bump":
        return (f"static void {call}(void) {{ for (uint64_t v = 0; v < 40; ++v) {{ uint64_t m = v * v, n = m;\n"
                f"  orig_{name}(&m, v * 7); rec_{name}(&n, v * 7);\n"
                f"  if (m != n) {{ fail(\"{name}\", v, 0, m, n); return; }} }} }}\n")
    if kind == "array":
        return (f"static void {call}(void) {{ for (unsigned n = 0; n < 16; ++n) {{ uint32_t m[2][9];\n"
                f"  for (unsigned i = 0; i < 9; ++i) m[0][i] = m[1][i] = i * i + 1;\n"
                f"  orig_{name}(m[0], n); rec_{name}(m[1], n);\n"
                f"  if (memcmp(m[0], m[1], sizeof m[0])) {{ fail(\"{name}\", n, 0, 0, 0); return; }} }} }}\n")
    return (f"static uint32_t callee(uint32_t *p, uint32_t v) {{ *p += 100; return v ^ 0x55; }}\n"
            f"static void {call}(void) {{ for (uint32_t v = 0; v < 40; ++v) {{ uint32_t m = 1, n = 1;\n"
            f"  uint64_t x = orig_{name}(callee, &m, v), y = rec_{name}((uint64_t)(uintptr_t)callee, &n, v);\n"
            f"  if (x != y || m != n) {{ fail(\"{name}\", v, 0, x, y); return; }} }} }}\n")


def recovered_unit(arch, name, report):
    """The report unchanged, except that ABI entry state gets defined values."""
    text = report
    for register in STACK[arch]:
        text = re.sub(rf"(?m)^    (uint64_t|uintptr_t) {register};$",
                      rf"    _Alignas(16) uint64_t entry_stack[512] = {{0}};\n"
                      rf"    \1 {register} = (\1)(uintptr_t)&entry_stack[384];", text)
    # Callee-saved registers and the return address hold the caller's values.
    text = re.sub(r"(?m)^    (uint64_t|uintptr_t|uint32_t) (in_(?:x(?:19|2\d|30)|rbx|rbp|r1[2-5]|r12|x29))(;)$",
                  r"    \1 \2 = 0x5a5a;", text)
    return text


def measure(tool, clang, fixture, functions, arch, level, directory):
    stem = f"{arch}-{level}"
    binary = directory / f"{stem}.so"
    run(clang, f"--target={arch}-linux-android28", f"-{level}", "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-ffp-contract=off",
        "-fuse-ld=lld", "-Wl,-Bsymbolic", f"-Wl,--image-base={IMAGE_BASE:#x}", fixture, "-o", binary)
    names = dict(line.split("\t")[1::-1] for line in run(tool, binary, "functions").splitlines() if line.startswith("0x"))
    missing = sorted(set(functions) - set(names))
    if missing:
        raise RuntimeError(f"{stem}: functions not discovered: {missing}")
    (directory / f"{stem}.mint").unlink(missing_ok=True)
    script = directory / f"{stem}.txt"
    lines = [f"edit {names[name]} prototype {prototype}" for name, (prototype, _) in functions.items()]
    listed = [name for name in functions if name != "patched_xor"]
    lines += [f"edit {names[name]} prototype {prototype}" for name, prototype in UNREACHED.items() if name in names]
    if "patched_xor" in functions:
        lines += [f"edit {names[PATCHED]} patch {PATCH[arch]}", f"decompile {names[PATCHED]}", "undo"]
        listed.insert(0, "patched_xor")
    lines += [f"decompile {names[name]}" for name in listed if name != "patched_xor"]
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    output = run(tool, binary, "--project", directory / f"{stem}.mint", "--script", script)
    reports = re.split(r"(?m)^(?=/\* Decompilation status: )", output)[1:]
    if len(reports) != len(functions):
        raise RuntimeError(f"{stem}: expected {len(functions)} reports, got {len(reports)}")
    result = dict(zip(listed, reports))
    if "patched_xor" in result:
        result["patched_xor"] = re.sub(rf"\b{PATCHED}\b", "patched_xor", result["patched_xor"])
    return stem, result


PRELUDE = """#include <stdio.h>
#include <stdlib.h>
#pragma clang diagnostic ignored "-Wdeprecated-non-prototype"
""" + SUPPORT.read_text(encoding="utf-8")
# NaN payloads are target-defined and documented as not modelled.
HELPERS = """static uint64_t bits_f32(float v) { return v != v ? 0x7fc00000u : op_f32_bits(v); }
static uint64_t bits_f64(double v) { return v != v ? 0x7ff8000000000000ull : op_f64_bits(v); }
static uint64_t bits_word(uint64_t v) { return v; }
#define same_bits(v) _Generic((v), float: bits_f32, double: bits_f64, default: bits_word)(v)
static uint32_t random_state = 1;
static uint32_t random_word(void) { random_state = random_state * 1664525u + 1013904223u; return random_state ^ random_state >> 15; }
"""


def execute(compiler, functions, arch, stem, reports, directory):
    results = {}
    original = directory / "original.c"
    declarations = "".join(f"extern {p.split('(')[0]} rec_{n}({p.split('(', 1)[1]};\n" for n, p in [*((n, p) for n, (p, _) in functions.items()), *UNREACHED.items()])
    usable, objects = [], []
    for name, report in reports.items():
        status = re.match(r"/\* Decompilation status: ([\w-]+)", report).group(1)
        if status != "complete":
            reason = re.search(r"(?m)^/\* \w[\w-]*: (.*) \*/$", report.split("\n", 1)[1])
            results[name] = (status, reason.group(1) if reason else "")
            continue
        source = directory / f"{stem}-{name}.c"
        renames = "".join(f"#define {n} rec_{n}\n" for n in (*functions, *UNREACHED))
        source.write_text(PRELUDE + renames + declarations + recovered_unit(arch, name, report), encoding="utf-8")
        target = source.with_suffix(".o")
        try:
            run(compiler, "-std=gnu11", "-O1", "-ffp-contract=off", "-w", "-fno-strict-aliasing", "-fsanitize=undefined",
                "-fno-sanitize-recover=undefined", "-c", source, "-o", target)
        except RuntimeError as error:
            results[name] = ("uncompilable", str(error))
            continue
        usable.append(name); objects.append(target)
    harness = directory / f"{stem}-main.c"
    stubs = "".join(f"{p.split('(')[0]} rec_{n}({p.split('(', 1)[1]} {{ fprintf(stderr, \"stub {n}\\n\"); exit(9); }}\n"
                    for n, (p, _) in functions.items() if n not in usable)
    stubs += "".join(f"{p.split('(')[0]} rec_{n}({p.split('(', 1)[1]} {{ fprintf(stderr, \"reached {n}\\n\"); exit(9); }}\n"
                     for n, p in UNREACHED.items())
    harness.write_text(PRELUDE + "#define EXPORT static __attribute__((noinline))\n" +
        "".join(f"#define {n} orig_{n}\n" for n in functions) + original.read_text(encoding="utf-8") +
        "".join(f"#undef {n}\n" for n in functions) + declarations + stubs +
        HELPERS + "uint64_t op_undefined() { return 0xdeadbeefcafef00dull; }\n"
        "static void fail(const char *n, uint64_t a, uint64_t b, uint64_t x, uint64_t y) {\n"
        "  printf(\"MISMATCH %s(%llx, %llx): expected %llx, got %llx\\n\", n, (unsigned long long)a, (unsigned long long)b,\n"
        "         (unsigned long long)x, (unsigned long long)y); }\n" +
        "".join(driver(n, *functions[n]) for n in functions) +
        mapped_image(directory / f"{stem}.so") +
        "int main(int c, char **v) { (void)c; map_image();\n" +
        # One child per function: a fault in one recovered body must not hide the others.
        "  dup2(1, 2); setvbuf(stdout, 0, _IONBF, 0);\n"
        "  for (int i = 1; i < c; ++i) {\n    printf(\"BEGIN %s\\n\", v[i]);\n    pid_t child = fork();\n"
        "    if (child == 0) {\n      alarm(20);\n" +
        "".join(f"      if (!strcmp(v[i], \"{n}\")) check_{n}();\n" for n in functions) +
        "      _exit(0);\n    }\n    int status = -1; waitpid(child, &status, 0);\n"
        "    printf(\"status %d\\nEND %s\\n\", status, v[i]);\n  }\n  return 0; }\n", encoding="utf-8")
    executable = directory / f"{stem}.out"
    run(compiler, "-std=gnu11", "-O1", "-ffp-contract=off", "-w", "-fsanitize=undefined", "-fno-sanitize-recover=undefined", harness, *objects,
        "-o", executable)
    result = subprocess.run([str(executable), *usable], capture_output=True, text=True, timeout=120, check=False)
    blocks = dict(re.findall(r"(?ms)^BEGIN (\w+)\n(.*?)^END \1$", result.stdout))
    for name in usable:
        detail = blocks.get(name, f"no result: {result.stderr[-500:]}").strip()
        results[name] = ("ok", "") if detail == "status 0" else ("mismatch", detail)
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool"); parser.add_argument("compiler"); parser.add_argument("clang")
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--only")
    args = parser.parse_args()
    functions = SUITES[args.fixture.stem]
    with tempfile.TemporaryDirectory(prefix="mint-semantic-") as temporary:
        directory = args.keep or Path(temporary)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "original.c").write_text(args.fixture.read_text(encoding="utf-8"), encoding="utf-8")
        jobs = [(a, l) for a in ARCHES for l in LEVELS if not args.only or args.only == f"{a}-{l}"]

        def one(job):
            arch, level = job
            stem, reports = measure(args.tool, args.clang, args.fixture, functions, arch, level, directory)
            return stem, execute(args.compiler, functions, arch, stem, reports, directory)

        with ThreadPoolExecutor(4) as pool:
            outcomes = dict(pool.map(one, jobs))
    bad, partial, passed = [], [], 0
    for stem, results in outcomes.items():
        for name, (state, detail) in results.items():
            if state == "ok":
                passed += 1
            elif state in ("partial", "budget-exhausted", "unsupported"):
                allowed = ALLOWED_PARTIAL.get((stem, name))
                (partial if allowed and allowed in detail else bad).append(f"{stem} {name}: {state}: {detail}")
            else:
                bad.append(f"{stem} {name}: {state}: {detail}")
    for (stem, name), reason in ALLOWED_PARTIAL.items():
        if name in functions and stem in outcomes and outcomes[stem][name][0] == "ok":
            bad.append(f"{stem} {name}: now complete, remove it from ALLOWED_PARTIAL ({reason})")
    print(f"{passed} functions equal to the source, {len(partial)} reported incomplete, {len(bad)} wrong")
    print("\n".join(partial + bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
