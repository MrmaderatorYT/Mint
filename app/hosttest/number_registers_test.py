"""Numbers that functions of one file hand to each other in registers (BLK-47, BLK-74, BLK-76 to BLK-79, BLK-81).

The header of a function and every call have to show its arguments, each in its register, with its type and with the
value that the source passes, and the result. In an ARM library without the convention for floating-point registers,
and in every program for 32-bit x86, a function that only its own file calls gets its `float` and `double` arguments in
registers all the same and returns such a value in one.

The functions are random, but the same in every run. Where each argument lies follows from the rules of the
conventions as they are written down here. The files have no symbols, and they are only read.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import random
import re
import struct
import sys
import tempfile

from semantic_differential_test import KEPT, run

LINKED = ("-fPIC", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wl,-Bsymbolic", "-Wl,--unresolved-symbols=ignore-all")
ARM = tuple(f"r{n}" for n in range(4))


class Target:
    def __init__(self, options, integers, numbers=8, local=False, exported=False, kinds="iffffdddq"):
        self.options, self.integers, self.numbers, self.kinds = options, integers, numbers, kinds
        self.local = local        # Only a function of the same file gets numbers in registers.
        self.exported = exported  # The compiler cannot leave out an argument that nobody reads.
        self.parts = integers is ARM


TARGETS = {
    "arm": Target(("--target=armv7a-linux-androideabi24", "-mfpu=neon", "-mfloat-abi=softfp", "-marm"), ARM, local=True),
    "thumb": Target(("--target=armv7a-linux-androideabi24", "-mfpu=neon", "-mfloat-abi=softfp", "-mthumb"), ARM, local=True),
    "hard": Target(("--target=armv7a-linux-gnueabihf", "-mfpu=neon", "-mfloat-abi=hard", "-marm"), ARM, exported=True),
    "hard-thumb": Target(("--target=armv7a-linux-gnueabihf", "-mfpu=neon", "-mfloat-abi=hard", "-mthumb"), ARM, exported=True),
    "x86": Target(("--target=i686-linux-android24",), ("ecx", "edx"), 3, local=True, kinds="iffdd"),
    "x86-64": Target(("--target=x86_64-linux-android24",), ("rdi", "rsi", "rdx", "rcx", "r8", "r9")),
    "aarch64": Target(("--target=aarch64-linux-android24",), tuple(f"x{n}" for n in range(8))),
    "riscv64": Target(("--target=riscv64-linux-android35",), tuple(f"a{n}" for n in range(8)), kinds="iffffddd"),
}
LEVELS = ("O0", "O1", "O2", "Os")
C_TYPES = {"i": "int", "f": "float", "d": "double", "q": "vec"}
SHOWN = {"uint32_t": "i", "uint64_t": "l", "float": "f", "double": "d", "__uint128_t": "q"}
PARTS = {"f": 1, "d": 2, "q": 4}
LOOPS = (
    "for (int k = si; k > 0; --k) if (sf * 2.0f > 0.75f) si++;",
    "for (int k = si; k > 0; --k) sd = sd * 0.125 + 0.75;",
    "for (int k = si; k > 0; --k) if (sd > 0.75) sf = sf * 0.125f;",
)
RESULTS = {
    "v": ("",),
    "i": ("return si + 1;", "int count = 0; for (int k = si; k > 0; --k) if (sf * 2.0f > 0.5f) ++count; return count;",
          "int count = 0; for (int k = si; k > 0; --k) if (sd > 0.5) count += k; return count;"),
    "f": ("return sf * 3.0f;", "float sum = 0; for (int k = si; k > 0; --k) sum += sf * 0.5f; return sum;"),
    "d": ("return sd * 3.0;", "double sum = 0; for (int k = si; k > 0; --k) sum += sd * 0.5; return sum;",
          "double most = 0; for (int k = si; k > 0; --k) { double next = sd; if (next > most) most = next; } return most;"),
    "q": ("return sq;",),
}
HEADER = re.compile(r"(?m)^(\w+) (\w+)\(([^;\n]*)\) \{$")
MORE = "This function can have more parameters than are shown"


def places(target, types):
    """The register of each argument."""
    integers, used, found = iter(target.integers), set(), []
    for kind in types:
        if kind == "i":
            found.append(next(integers))
        elif kind == "l":
            # Eight bytes start with an even register.
            first = next(integers)
            first = next(integers) if int(first[1:]) % 2 else first
            found.append(f"{first}_{next(integers)}")
        elif target.parts:
            # The first place that is free and aligned, also one between two other arguments.
            size = PARTS[kind]
            first = next(at for at in range(0, 16, size) if not used & set(range(at, at + size)))
            used |= set(range(first, first + size))
            found.append({"f": "s", "d": "d", "q": "q"}[kind] + str(first // size))
        else:
            at = next(n for n in range(target.numbers) if n not in used)
            used.add(at)
            found.append(f"xmm{at}" if target.integers[0] in ("ecx", "rdi") else f"f{10 + at}" if target.integers[0] == "a0" else {"f": "s", "d": "d", "q": "q"}[kind] + str(at))
    return found


def fits(target, types):
    try:
        places(target, types)
    except StopIteration:
        return False
    return True


def split(place):
    """A vector that is only stored can be two or four numbers as well."""
    at = int(place[1:]) if place[0] == "q" else -1
    return [{f"d{at * 2 + n}" for n in range(2)}, {f"s{at * 4 + n}" for n in range(4)}] if at >= 0 else []


def number(kind, serial):
    """A constant that nothing else in the file has, as C and as the text shows it."""
    if kind == "i":
        return str(0x4100 + serial), f"0x{0x4100 + serial:x}"
    value = serial + 0.375
    bits = struct.unpack("<I", struct.pack("<f", value))[0] if kind == "f" else struct.unpack("<Q", struct.pack("<d", value))[0]
    return f"{value}{'f' if kind == 'f' else ''}", f"op_abi_float_argument(0x{bits:x}, {4 if kind == 'f' else 8})"


class Function:
    def __init__(self, name, types, read, result):
        self.name, self.types, self.read, self.result = name, types, read, result
        self.calls = []  # (callee, its arguments: a position in `types`, or the text of a constant)

    def idle(self):
        """Whether the compiler can leave out a call of it."""
        return self.result == "v" and not any(self.read) and all(callee.idle() for callee, _ in self.calls)

    def unset(self, target):
        """Registers of the calls in its body that nobody has to fill, because no callee reads them."""
        found = set()
        for callee, _ in self.calls:
            found |= callee.unset(target) | {place for place, read in zip(places(target, callee.types), callee.read) if not read}
        # A list that shows one of them shows the integer registers in front of it, too.
        last = max((target.integers.index(place) for place in found if place in target.integers), default=-1)
        return found | set(target.integers[:last + 1])


def source(target, choose):
    """Functions, and one that calls each of them twice."""
    functions, code, serial = [], ["#define EXPORTED __attribute__((visibility(\"default\")))", "typedef float vec __attribute__((vector_size(16)));", "volatile int si; volatile float sf; volatile double sd; volatile vec sq; volatile unsigned long long sw;"], 0
    for index in range(40):
        types = []
        for _ in range(choose.randint(1, len(target.kinds))):
            kind = choose.choice(target.kinds)
            if fits(target, [*types, kind]):
                types.append(kind)
        # The compiler leaves out what nobody reads. Where it cannot, the place in front of the others stays empty.
        read = [not target.exported or choose.random() < 0.7 for _ in types]
        function = Function(f"f{index}", types, read, choose.choice("vifd" + "q" * ("q" in target.kinds)))
        names = [f"p{n}" for n in range(len(types))]
        body = []
        given = {}
        callee = choose.choice(functions) if functions and choose.random() < 0.5 else None
        if callee is not None:
            # What the caller only hands on it does not read itself.
            passed = []
            for kind, wanted in zip(callee.types, callee.read):
                own = [n for n, mine in enumerate(types) if mine == kind and n not in given and read[n]]
                if own and choose.random() < 0.7:
                    given[own[0]] = wanted and choose.random() < 0.5
                    passed.append(own[0])
                elif kind == "q":
                    passed = None
                    break
                else:
                    serial += 1
                    passed.append(number(kind, serial))
            if passed is None:
                given = {}
            else:
                function.calls.append((callee, passed))
                body.append(f"{callee.name}({', '.join(names[item] if isinstance(item, int) else item[0] for item in passed)});")
        stores = [f"{{ union {{ vec v; unsigned long long w[2]; }} u = {{ {names[n]} }}; sw = u.w[0] ^ u.w[1]; }}" if kind == "q" and choose.random() < 0.5 else f"s{kind} = {names[n]};"
                  for n, kind in enumerate(types) if read[n] and not given.get(n, False)]
        choose.shuffle(stores)
        body = stores + body if choose.random() < 0.5 else body + stores
        # A loop keeps numbers of its own in registers, next to the arguments and to the result.
        if choose.random() < 0.3:
            body.insert(choose.randint(0, len(body)), choose.choice(LOOPS))
        result = choose.choice(RESULTS[function.result])
        code.append(f"{'EXPORTED' if target.exported else 'static'} __attribute__((noinline)) "
                    f"{C_TYPES.get(function.result, 'void')} {function.name}"
                    f"({', '.join(f'{C_TYPES[kind]} {name}' for kind, name in zip(types, names)) or 'void'}) {{ {' '.join(body)} {result} }}")
        functions.append(function)
    callers = []
    for function in functions:
        caller = Function(f"api_{function.name}", [], [], "v")
        body = []
        for turn in range(2):
            passed = []
            for kind in function.types:
                serial += 1
                passed.append(("sq", None) if kind == "q" else number(kind, serial))
            caller.calls.append((function, passed))
            # The compiler returns nothing that nobody wants. One result is only stored, the other one goes into a calculation.
            used = {"f": " * 0.5f", "d": " * 0.5"}.get(function.result, "") if turn else ""
            body.append(f"{'' if function.result == 'v' else f's{function.result} = '}{function.name}({', '.join(item[0] for item in passed)}){used};")
        code.append(f"EXPORTED void {caller.name}(void) {{ {' si++; '.join(body)} si--; }}")
        callers.append(caller)
    return "\n".join(code) + "\n", functions, callers


def written(text, item):
    """An argument and all that is written to the variables in it, one after the other. A register that a loop uses for
    something else as well is a variable in the text, and so is the argument that lies in it."""
    values = {}
    for name, value in re.findall(r"(?m)^\s+([jv][0-9a-f]+\w*) = (.*);$", text):
        values.setdefault(name, []).append(value)
    found, pending = [], [item]
    while pending:
        found.append(pending.pop())
        for name in re.findall(r"\b[jv][0-9a-f]+\w*", found[-1]):
            pending += values.pop(name, [])
    return "\n".join(found)


def arguments(text, at):
    """The arguments of the call whose list starts at `at`, right behind its parenthesis."""
    found, depth, start = [], 0, at
    while depth >= 0:
        letter = text[at]
        if letter in "([":
            depth += 1
        elif letter in ")]":
            depth -= 1
        if depth < 0 or (letter == "," and depth == 0):
            found.append(text[start:at].strip())
            start = at + 1
        at += 1
    return [item for item in found if item]


def left_over(text, riscv):
    """What a call does not read, and how a register holds a number: neither belongs into the text."""
    code = re.sub(r"(?s)/\*.*?\*/", "", text)
    def count(word):
        return len(re.findall(rf"\b{word}\b", code))
    # The return reads the first two, and the last one can hold the second number of a result.
    unseen = ("in_lr", "in_ra", "in_xmm1")
    found = [f"nobody reads {word}" for word in re.findall(r"(?m)^    \w+ (in_\w+);$", code) if word not in unseen and count(word) < 2]
    found += [f"nobody reads the result {word}" for word in re.findall(r"(?m)^\s+(\w+) = \(\([\w ]+\(\*\)", code) if count(word) < 3]
    # A `float` of RISC-V has ones above it, and a register without them holds no number.
    numbers = [arguments(code, place.end())[0] for place in re.finditer(r"\bop_abi_float_(?:argument|result)\(", code)] if riscv else []
    return found + [f"{value} is a register, not a number" for value in numbers if "0xffffffff00000000" in value] + ["a number is taken out of a register that holds one"] * (riscv and "0x7fc00000" in code)


def check(tool, clang, name, level, number, directory):
    target = TARGETS[name]
    # The functions of one target are the same at every level.
    code, functions, callers = source(target, random.Random(f"number registers {name}{f' {number}' if number else ''}"))
    problems, stem = [], directory / (f"{name}-{level}" + (f"-{number}" if number else ""))
    stem.mkdir()
    (stem / "source.c").write_text(code, encoding="utf-8")
    run(clang, *target.options, *LINKED, f"-{level}", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fvisibility=hidden", "-w", stem / "source.c", "-o", stem / "full.so")
    run(clang.parent / "llvm-strip", stem / "full.so", "-o", stem / "image.so")
    symbols = {fields[2]: int(fields[0], 16) & (~1 if "thumb" in name else ~0) for fields in map(str.split, run(clang.parent / "llvm-nm", stem / "full.so").splitlines()) if len(fields) == 3}
    listed = [function for function in functions + callers if function.name in symbols]
    if len(listed) != len(functions) + len(callers) and level == "O0":
        problems.append(f"{name}-{level}: {len(functions) + len(callers) - len(listed)} functions are missing")
    script = stem / "script.txt"
    script.write_text("".join(f"decompile 0x{symbols[function.name]:x}\n" for function in listed), encoding="utf-8")
    texts = re.split(r"(?m)^(?=/\* Decompilation status: )", run(tool, stem / "image.so", "--script", script))[1:]
    if len(texts) != len(listed):
        raise RuntimeError(f"{name}-{level}: {len(texts)} texts for {len(listed)} functions")
    # Without optimization the compiler keeps the convention of the file.
    chosen = not target.local or level != "O0"
    counts = {"functions": 0, "arguments": 0, "calls": 0, "results": 0, "values": 0}
    names = {function.name: function.name if target.exported else f"sub_{symbols[function.name]:x}" for function in listed}
    headers = {}
    for function, text in zip(listed, texts):
        if match := HEADER.search(text):
            headers[function.name] = match[1], [tuple(item.split()) for item in match[3].split(", ")] if match[3] not in ("", "void") else []

    def fail(function, what):
        problems.append(f"{name}-{level} {function.name}({', '.join(C_TYPES[kind] for kind in function.types)}): {what}")

    for function, text in zip(listed, texts):
        if function.name not in headers:
            fail(function, "no header")
            continue
        for what in left_over(text, name == "riscv64"):
            fail(function, what)
        result, shown = headers[function.name]
        if ("...",) in shown:
            fail(function, "it has no list of arguments")
            shown.remove(("...",))
        have = {item.removeprefix("a_"): kind for kind, item in shown}
        counts["functions"] += 1
        if not chosen:
            if any(re.fullmatch(r"[sdq]\d+|xmm\d", place) for place in have) or result == "__uint128_t":
                fail(function, f"{result} and {shown}, and no compiler uses these registers here")
            continue
        own = places(target, function.types)
        parameters = ", ".join(f"{kind} {item}" for kind, item in shown)
        order = list(have)
        # Two words behind a register that nobody reads look like one value of eight bytes.
        if target.parts and "r2_r3" in have and "r1" in own and not function.read[own.index("r1")]:
            del have["r2_r3"]
            have |= {"r2": "uint32_t", "r3": "uint32_t"}
        for kind, place, read in zip(function.types, own, function.read):
            if not read:
                continue
            counts["arguments"] += 1
            if place in have:
                if kind != "i" and SHOWN.get(have[place]) != kind:
                    fail(function, f"{place} is a {have[place]}")
            elif not any(parts <= set(have) for parts in split(place)):
                fail(function, f"no parameter in {place}: {parameters}")
        passed = set(own).union(*(parts for place in own for parts in split(place)))
        passed |= function.unset(target)
        # Where the compiler cannot leave out what nobody reads there can be something else in front of an argument.
        if set(have) - passed and not (target.exported and ("q" in function.types or not all(function.read))):
            fail(function, f"nobody passes {sorted(set(have) - passed)}: {parameters}")
        if target.parts and places(target, [SHOWN.get(kind, "i") for kind, _ in shown]) != order:
            fail(function, f"the arguments of the list {parameters} do not arrive there")
        if MORE in text and not function.calls:
            fail(function, "the text says that there can be more parameters")
        want = {"f": "float", "d": "double", "q": "__uint128_t"}.get(function.result)
        counts["results"] += want is not None
        if want is not None and result != want:
            fail(function, f"the result is {result}")
        # What the last call leaves can be the result, too.
        if want is None and result in ("float", "double", "__uint128_t") and result not in {headers.get(callee.name, ("",))[0] for callee, _ in function.calls}:
            fail(function, f"there is no result, but {result}")
        for callee, given in function.calls:
            if callee.name not in headers or (target.exported and callee.idle()):
                continue
            counts["calls"] += 1
            values = {}
            for kind, place, read, item in zip(callee.types, places(target, callee.types), callee.read, given):
                if read and kind != "q":
                    # Without optimization it goes through the frame, on RISC-V also the upper part of a constant.
                    values[place] = "" if level == "O0" and (isinstance(item, int) or (kind == "i" and name == "riscv64")) else \
                        rf"\ba_{own[item]}\b" if isinstance(item, int) else re.escape(item[1])
            wanted = [values.get(item.removeprefix("a_"), "") for _, item in headers[callee.name][1]]
            found = list(re.finditer(r"\(\(([\w ]+)\(\*\)\([^()]*\)\)" + names[callee.name] + r"\)\(", text))
            sites = [arguments(text, place.end()) for place in found]
            # Also where nobody looks at the result.
            if others := {place[1] for place in found} - {headers[callee.name][0]}:
                fail(function, f"{callee.name} is a function of type {headers[callee.name][0]}, and the call shows {sorted(others)}")
            if not any(len(site) == len(wanted) and all(re.search(value, written(text, item)) for value, item in zip(wanted, site)) for site in sites):
                fail(function, f"no call of {callee.name} has {wanted}: {sites}")
            counts["values"] += len(values)
    return problems, counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("clang", type=Path)
    parser.add_argument("--only", default="", help="a target, or a target and a level as in arm-O2")
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--show", type=int, default=60, help="how many problems to print")
    parser.add_argument("--set", type=int, nargs="+", default=[0], help="numbers that stand for sets of random functions")
    parser.add_argument("--kept", action="store_true", help="the callers know which registers a function leaves alone")
    options = parser.parse_args()
    names = list(TARGETS)
    if options.kept:
        # A number that waits beside a result in one of q0 to q3 of ARM is a known limit.
        names = [name for name in names if name != "x86" and not TARGETS[name].parts]
        for name in names:
            TARGETS[name].options += KEPT
    jobs = [(name, level, number) for number in options.set for name in names for level in LEVELS[options.kept:] if f"{name}-{level}".startswith(options.only)]
    with tempfile.TemporaryDirectory() as temporary, ThreadPoolExecutor(4) as pool:
        directory = options.keep or Path(temporary)
        results = list(pool.map(lambda job: check(options.tool, options.clang, *job, directory), jobs))
    problems = [problem for found, _ in results for problem in found]
    for problem in problems[:options.show]:
        print(problem, file=sys.stderr)
    total = {key: sum(counts[key] for _, counts in results) for key in results[0][1]}
    print(f"number registers: {len(jobs)} images, {total['functions']} functions, {total['arguments']} arguments, {total['results']} results, "
          f"{total['calls']} calls with {total['values']} arguments, {len(problems)} problems")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
