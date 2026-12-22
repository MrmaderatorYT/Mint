"""Check Mint's ELF64 Pseudo-C against scalar and memory oracles."""

import argparse
from itertools import product
from pathlib import Path
import re
import subprocess
import tempfile

from elf64_semantics_test import evaluate_c, run


TARGETS = {"aarch64": (183, "aapcs64", "mrs"), "x86_64": (62, "sysv64", "cpuid")}
MASK32 = (1 << 32) - 1
WORDS = (
    0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0xFF80, 0xFFFF,
    0x12345678, 0x7FFFFFFF, 0x80000000, 0x80000080, 0xFFFFFF01, MASK32,
)
COUNTS = (0, 1, 15, 16, 31, 32, 33, 63, 64, 0x8000001F, MASK32)
NARROW_COUNTS = (*range(34), 63, 64, 0x8000001F, MASK32)
NARROW_SHIFTS = tuple(product(("shl", "shr", "sar"), (8, 16)))
SHIFT_PROTOTYPE = "uint32_t(uint32_t input, uint32_t count)"
PROTOTYPES = {
    "mint_width": "uint64_t(uint32_t input, uint32_t other)",
    "mint_logical_shifts": "uint64_t(uint32_t input, uint32_t count)",
    "mint_memory": "uint32_t(uint32_t choose, uint32_t* value, uint32_t input)",
    "mint_unknown_register": "uint32_t()",
    "mint_unknown_memory": "uint32_t()",
    "mint_unknown_overwrite": "uint32_t()",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def executable_report(compiler, directory, arch, report, abi, name, cases, body, oracle):
    require(f"Authoritative ABI: {abi};" in report, f"{name}: missing target ABI\n{report}")
    samples = ",\n".join(
        "    {" + ", ".join(f"UINT32_C({value})" for value in arguments) + "}"
        for arguments in cases
    )
    driver = f"""
int main(void) {{
    const uint32_t cases[][{len(cases[0])}] = {{
{samples}
    }};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {{
        const uint32_t *sample = cases[i];
{body}
    }}
    return 0;
}}
"""
    lines = evaluate_c(compiler, directory, arch, name, report, driver)
    require(len(lines) == len(cases), f"{name}: expected {len(cases)} results, got {len(lines)}")
    for arguments, line in zip(cases, lines):
        expected = oracle(*arguments)
        require(line == expected, f"{name}{arguments}: expected {expected!r}, got {line!r}\n{report}")


def scalar_width(input_word, other):
    narrow = input_word & 255
    signed = narrow if narrow < 128 else narrow - 256
    total = (signed + ((input_word >> 8) & 65535) + other) & MASK32
    return str((total << 16) | (input_word & 65535))


def logical_shifts(input_word, count):
    amount = count % 32
    left = (input_word * (1 << amount)) & MASK32
    right = input_word // (1 << amount)
    return str((left << 32) | right)


def branch_memory(choose, initial, input_word):
    selected, final = (initial, input_word ^ 5) if choose else (6, input_word)
    return f"{(selected + final) & MASK32} {final}"


def x86_shift_branch(input_word, count):
    amount = count % 32
    zero = input_word == MASK32 if amount == 0 else ((input_word << amount) & MASK32) == 0
    return "22" if zero else "11"


def x86_shift_carry(input_word, count):
    # TEST clears CF, a zero count leaves it, and otherwise it is the last bit out.
    amount = count % 32
    return "22" if amount and (input_word >> (32 - amount)) & 1 else "11"


def x86_narrow_shift(kind, width, input_word, count):
    # The x86 specification masks COUNT to five bits, then applies that many
    # single-bit shifts. Keep the oracle independent of the widened MintIR.
    mask = (1 << width) - 1
    result = input_word & mask
    for _ in range(count % 32):
        if kind == "shl":
            result = (result * 2) & mask
        elif kind == "shr":
            result //= 2
        else:
            sign = result & (1 << (width - 1))
            result = (result // 2) | sign
    return (input_word & ~mask) | result


def x86_narrow_branch(input_word, count):
    if count % 32 == 0:
        zero = input_word == MASK32  # preserved ZF from CMP before the shift
    else:
        zero = (x86_narrow_shift("shl", 8, input_word, count) & 0xFF) == 0
    return "22" if zero else "11"


def check_fallback(mint, project, entries, mnemonic):
    reports = {}
    for name in ("mint_unknown_register", "mint_unknown_memory", "mint_unknown_overwrite"):
        entry = entries[name]
        args = ("--project", str(project))
        listing = mint(f"{name} listing", *args, "listing", entry)
        # The address is taken from the actual disassembly rather than an
        # instruction offset hard-coded to the assembler's chosen encoding.
        matches = re.findall(rf"^(0x[0-9a-f]+)\t[^\n]*\b{mnemonic}\b", listing, re.M)
        require(matches, f"{name}: missing {mnemonic} instruction\n{listing}")
        report = mint(f"{name} partial output", *args, "decompile", entry)
        require(report.startswith("/* Decompilation status: partial */\n"),
                f"{name}: unsupported instruction must produce a partial result\n{report}")
        diagnostic = rf"(?m)^/\* partial: Instruction semantics are unmodeled.*\b{mnemonic}\b .*\({matches[0]}\) \[[^\]]*\] \*/$"
        require(re.search(diagnostic, report), f"{name}: missing opcode/address diagnostic\n{report}")
        reports[name] = report

    register = reports["mint_unknown_register"]
    returns = re.findall(r"(?m)^\s+return ([^;]+);", register)
    require("op_undefined()" in register and len(returns) == 1 and "0x2a" not in returns[0],
            f"unmodeled register result retained a stale value or invented certainty\n{register}")

    memory = reports["mint_unknown_memory"]
    store = re.search(r"(?m)^\s+\*\(uint32_t\*\).+=.*0x35.*;", memory)
    unknown = re.search(r"(?m)^\s+/\* unmodelled instruction #", memory)
    load = re.search(r"(?m)^\s+\w+ = \*\(uint32_t\*\).+;", memory)
    require(store and unknown and load and store.start() < unknown.start() < load.start(),
            f"unmodeled effects must retain the store and subsequent load in order\n{memory}")
    require("General memory: 0 exact store/load dependencies; 1 alias barriers" in memory,
            f"the load must have no forwarded value across the unknown instruction\n{memory}")

    overwritten = reports["mint_unknown_overwrite"]
    require(re.search(r"(?m)^\s+return [^;]*\b0x39\b[^;]*;", overwritten),
            f"known overwrite after the unknown instruction was lost\n{overwritten}")


def verify(tool, compiler, arch, fixture, directory):
    machine, abi, mnemonic = TARGETS[arch]
    with fixture.open("rb") as source:
        identity = source.read(20)
    require(identity[:6] == b"\x7fELF\x02\x01" and int.from_bytes(identity[18:20], "little") == machine,
            f"{fixture.name}: expected a little-endian ELF64 for {arch}")

    def mint(stage, *arguments):
        return run(f"{arch}/{stage}", tool, str(fixture), *arguments)

    project = directory / "test.mint"
    functions = mint("discover fixture functions", "functions")
    entries = {}
    prototypes = dict(PROTOTYPES)
    if arch == "x86_64":
        prototypes.update({f"mint_{kind}{width}": SHIFT_PROTOTYPE for kind, width in NARROW_SHIFTS})
        for name in ("mint_shift_branch", "mint_shift_carry", "mint_shl8_branch", "mint_undefined_flag"):
            prototypes[name] = SHIFT_PROTOTYPE
        prototypes["mint_shl8_immediate"] = "uint32_t()"
    for name, prototype in prototypes.items():
        matches = re.findall(rf"^(0x[0-9a-f]+)\t{name}\t", functions, re.M)
        require(len(matches) == 1, f"expected one {name} function\n{functions}")
        entries[name] = matches[0]
        mint(f"set ABI prototype for {name}", "--project", str(project), "edit", matches[0], "prototype", prototype)

    def report(name):
        return mint(f"decompile {name}", "--project", str(project), "decompile", entries[name])

    arithmetic_cases = list(product(WORDS, repeat=2))
    executable_report(compiler, directory, arch, report("mint_width"), abi, "mint_width",
                      arithmetic_cases, '        printf("%" PRIu64 "\\n", mint_width(sample[0], sample[1]));',
                      scalar_width)

    shift_cases = list(product(WORDS, COUNTS))
    executable_report(compiler, directory, arch, report("mint_logical_shifts"), abi, "mint_logical_shifts",
                      shift_cases, '        printf("%" PRIu64 "\\n", mint_logical_shifts(sample[0], sample[1]));',
                      logical_shifts)
    if arch == "x86_64":
        lines = evaluate_c(compiler, directory, arch, "mint_shl8_immediate",
                           report("mint_shl8_immediate"), """
int main(void) {
    printf("%" PRIu32 "\\n", mint_shl8_immediate());
    return 0;
}
""")
        require(lines == ["0"], f"shl AL, 8 with AL=1 must yield 0, got {lines!r}")
        narrow_cases = list(product(WORDS, NARROW_COUNTS))
        for kind, width in NARROW_SHIFTS:
            name = f"mint_{kind}{width}"
            executable_report(compiler, directory, arch, report(name), abi, name,
                              narrow_cases, f'        printf("%" PRIu32 "\\n", {name}(sample[0], sample[1]));',
                              lambda value, count: str(x86_narrow_shift(kind, width, value, count)))
        executable_report(compiler, directory, arch, report("mint_shl8_branch"), abi, "mint_shl8_branch",
                          narrow_cases, '        printf("%" PRIu32 "\\n", mint_shl8_branch(sample[0], sample[1]));',
                          x86_narrow_branch)
        executable_report(compiler, directory, arch, report("mint_shift_branch"), abi, "mint_shift_branch",
                          shift_cases, '        printf("%" PRIu32 "\\n", mint_shift_branch(sample[0], sample[1]));',
                          x86_shift_branch)
        executable_report(compiler, directory, arch, report("mint_shift_carry"), abi, "mint_shift_carry",
                          shift_cases, '        printf("%" PRIu32 "\\n", mint_shift_carry(sample[0], sample[1]));',
                          x86_shift_carry)
        carry = report("mint_undefined_flag")
        listing = mint("undefined flag listing", "--project", str(project), "listing", entries["mint_undefined_flag"])
        shift = re.search(r"(?m)^(0x[0-9a-f]+)\t[^\n]*\bbsf\b", listing)
        require(carry.startswith("/* Decompilation status: partial */\n") and
                shift and f"Machine value is undefined or unmodeled ({shift[1]})" in carry and
                "op_undefined()" in carry,
                f"an undefined flag must be explicit when a branch uses it\n{carry}")

    memory_cases = list(product((0, 1, 0x80000000, MASK32), WORDS, WORDS))
    executable_report(compiler, directory, arch, report("mint_memory"), abi, "mint_memory", memory_cases,
                      """        uint32_t cell = sample[1];
        uint32_t returned = mint_memory(sample[0], &cell, sample[2]);
        printf("%" PRIu32 " %" PRIu32 "\\n", returned, cell);""", branch_memory)

    check_fallback(mint, project, entries, mnemonic)
    print(f"{arch}: {len(arithmetic_cases)} width cases, {len(shift_cases)} shift cases, "
          f"{len(memory_cases)} control-flow/memory cases and 3 fallback functions passed")
    if arch == "x86_64":
        print(f"{arch}: {len(shift_cases)} shift branch cases and live carry fallback passed")
        print(f"{arch}: {len(narrow_cases) * len(NARROW_SHIFTS)} narrow shift cases, "
              f"{len(narrow_cases)} narrow shift branch cases and the audit immediate passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool")
    parser.add_argument("compiler")
    parser.add_argument("arch", choices=TARGETS)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix=f"mint-production-{args.arch}-") as directory:
        try:
            verify(args.tool, args.compiler, args.arch, args.fixture, Path(directory))
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
            parser.exit(1, f"{args.arch}: {error}\n")


if __name__ == "__main__":
    main()
