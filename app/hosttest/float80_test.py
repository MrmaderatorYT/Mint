"""The interpreter calculates like an x87 register: every result is the exact one, rounded once.

The exact results are whole numbers with a power of two here, so nothing depends on how this computer calculates. The
operands favour the places where rounding is decided: ties, long runs of ones, carries, both ends of the exponent.
"""

from math import isqrt
import random
import subprocess
import sys

BIAS = 16383 + 63
INFINITE, NAN = 0x7fff << 64 | 1 << 63, "nan"
# Digits, and the exponents of the last digit of the smallest and of the largest numbers.
FORMATS = {"extended": (64, 1 - BIAS, 0x7ffe - BIAS), "double": (53, -1074, 971), "float": (24, -149, 104)}


def value(bits):
    """(digits, exponent) of the size of a number, "infinite", or NAN."""
    field, digits = bits >> 64 & 0x7fff, bits & ((1 << 64) - 1)
    if field == 0x7fff:
        return "infinite" if digits == 1 << 63 else NAN
    return digits, max(field, 1) - BIAS


def cut(digits, down):
    """digits / 2^down as a whole number, and the part behind it: 0 nothing, 1 less than half, 2 half, 3 more."""
    rest = digits & ((1 << down) - 1)
    half = 1 << down >> 1
    return digits >> down, 0 if rest == 0 else 1 if rest < half else 2 if rest == half else 3


def encoded(digits, exponent, negative, kind="extended", more=False):
    """The bits of the nearest number. `more` says that the exact size is a little above digits * 2^exponent."""
    size, lowest, highest = FORMATS[kind]
    digits, exponent = digits << 2 | more, exponent - 2
    down = max(digits.bit_length() - size, lowest - exponent)
    whole, rest = (digits << -down, 0) if down <= 0 else cut(digits, down)
    exponent += down
    whole += rest == 3 or (rest == 2 and whole & 1)  # Ties go to the even one.
    if whole >> size:
        whole, exponent = whole >> 1, exponent + 1
    infinite = whole != 0 and exponent > highest
    if kind == "extended":
        return negative << 79 | (INFINITE if infinite else (exponent + BIAS if whole >> 63 else 0) << 64 | whole)
    width, leading = {"double": 64, "float": 32}[kind], 1 << (size - 1)
    field = (1 << (width - size)) - 1 if infinite else exponent - lowest + 1 if whole & leading else 0
    return negative << (width - 1) | field * leading | (0 if infinite else whole & (leading - 1))


def widened(bits, kind):
    size, lowest, _ = FORMATS[kind]
    width = {"double": 64, "float": 32}[kind]
    leading, top = 1 << (size - 1), (1 << (width - size)) - 1
    sign, field, part = bits >> (width - 1) & 1, bits >> (size - 1) & top, bits & (leading - 1)
    if field == top:
        return NAN if part else sign << 79 | INFINITE
    return encoded(part | (leading if field else 0), max(field, 1) - 1 + lowest, sign)


def total(x, y, negative, other):
    """The exact sum of two finite numbers with their signs."""
    low = min(x[1], y[1])
    return (-1 if negative else 1) * (x[0] << (x[1] - low)) + (-1 if other else 1) * (y[0] << (y[1] - low)), low


def exact(operation, a, b):
    """What the line must answer: bits, NAN, or a word."""
    if operation in ("from_double", "from_float"):
        return widened(a & ((1 << 64) - 1 if operation == "from_double" else (1 << 32) - 1), operation[5:])
    if operation == "from_integer":
        number = (a & ((1 << 64) - 1)) - (a >> 63 & 1) * (1 << 64)
        return encoded(abs(number), 0, number < 0)
    x, y, negative, other = value(a), value(b), a >> 79 & 1, b >> 79 & 1
    finite, both = isinstance(x, tuple), isinstance(x, tuple) and isinstance(y, tuple)
    if operation == "order":
        if NAN in (x, y):
            return "unordered"
        if not both:
            left, right = ((-1 if sign else 1) * (part == "infinite") for part, sign in ((x, negative), (y, other)))
        else:
            left, right = total(x, y, negative, not other)[0], 0
        return "less" if left < right else "equal" if left == right else "greater"
    if operation == "integer":
        if not finite:
            return "none"
        whole = (-1 if negative else 1) * (x[0] << x[1] if x[1] > 0 else x[0] >> -x[1])
        return whole & ((1 << 8 * b) - 1) if -(1 << 8 * b - 1) <= whole < 1 << 8 * b - 1 else "none"
    if x == NAN or (y == NAN and operation in ("add", "multiply", "divide")):
        return NAN
    if operation in ("double", "float"):
        width, size = (64, 53) if operation == "double" else (32, 24)
        return encoded(*x, negative, operation) if finite else negative << (width - 1) | ((1 << (width - size)) - 1) << (size - 1)
    if operation == "round":
        if not finite or x[1] >= 0:
            return a
        whole, rest = cut(x[0], -x[1])
        away = [rest == 3 or (rest == 2 and whole & 1), negative and rest, not negative and rest, 0, rest >= 2][b]
        return encoded(whole + bool(away), 0, negative)
    if operation == "root":
        if finite and x[0] == 0:
            return a
        if negative:
            return NAN
        if not finite:
            return a
        digits, exponent = x[0] << 130 + (x[1] & 1), x[1] - 130 - (x[1] & 1)
        root = isqrt(digits)
        return encoded(root, exponent // 2, 0, more=root * root != digits)
    if operation == "add":
        if both:
            number, exponent = total(x, y, negative, other)
            return encoded(abs(number), exponent, number < 0 or (x[0] == y[0] == 0 and negative and other))
        return NAN if x == y and negative != other else b if finite else a
    sign = negative ^ other
    if operation == "multiply":
        if both:
            return encoded(x[0] * y[0], x[1] + y[1], sign)
        return NAN if 0 in (x[0], y[0]) else sign << 79 | INFINITE
    if both and y[0] != 0:
        whole, rest = divmod(x[0] << 140, y[0])
        return encoded(whole, x[1] - 140 - y[1], sign, more=rest != 0)
    if both:  # A division by zero.
        return NAN if x[0] == 0 else sign << 79 | INFINITE
    return NAN if x == y else sign << 79 | (0 if finite else INFINITE)


def operands(count):
    random.seed(80)
    word = lambda: random.getrandbits(64)

    def digits():
        kind, place = random.randrange(6), random.randrange(64)
        return [~0 << place, 1 << place | 1 << random.randrange(64), word() & ~0 << place, word() | (1 << place) - 1, word(), word()][kind] & (1 << 64) - 1

    def number():
        kind, sign, middle = random.randrange(40), random.getrandbits(1) << 79, 0x3fff
        if kind < 3:
            return sign | (0, INFINITE, INFINITE | 1 << 62)[kind]
        if kind < 6:
            return sign | digits() >> 1
        # Near both ends of the exponents of the three formats, or in the middle.
        ends = [(1, 130), (0x7ffe - 130, 131), (middle - 1086, 80), (middle - 180, 60), (middle + 1018, 8), (middle + 122, 8)]
        start, span = ends[kind % 6] if kind < 18 else (middle - 70, 140)
        return sign | (start + random.randrange(span)) << 64 | digits() | 1 << 63

    for turn in range(count):
        a, b = number(), number()
        yield from (("add", a, b), ("multiply", a, b), ("divide", a, b), ("root", a, 0), ("round", a, turn % 5), ("double", a, 0), ("float", a, 0), ("order", a, b),
                    ("integer", a, (4, 8)[turn % 2]), ("from_double", word(), 0), ("from_float", word() >> 32, 0), ("from_integer", digits(), 0))
        if turn % 8 == 0:
            # The same number, its opposite, a neighbour, and the numbers below the smallest normal ones.
            yield from (("order", a, a), ("add", a, a ^ 1 << 79), ("add", a, a ^ 1 << 79 ^ 1), ("from_double", digits() >> 12, 0), ("from_float", digits() >> 41, 0))


def main():
    lines = list(operands(8000))
    result = subprocess.run([sys.argv[1]], input="".join(f"{operation} {a:x} {b:x}\n" for operation, a, b in lines), capture_output=True, text=True, timeout=60, check=True)
    answers, wrong, seen = result.stdout.splitlines(), [], {}
    if len(answers) != len(lines):
        raise SystemExit(f"{len(answers)} answers to {len(lines)} operations")
    for (operation, a, b), answer in zip(lines, answers):
        expected = exact(operation, a, b)
        seen[operation] = seen.get(operation, 0) + (expected != NAN)
        if expected == NAN:  # Every NaN is right.
            top = {"double": 0x7ff << 52, "float": 0xff << 23}.get(operation)
            right = value(int(answer, 16)) == NAN if top is None else int(answer, 16) & top == top and int(answer, 16) & (top & -top) - 1 != 0
        else:
            right = answer == (expected if isinstance(expected, str) else f"{expected:020x}")
        if not right:
            wrong.append(f"{operation} {a:020x} {b:020x}: {answer}, not {expected if isinstance(expected, str) else f'{expected:020x}'}")
    print(f"{len(lines)} operations, {len(wrong)} wrong; numbers for each: {', '.join(f'{name} {count}' for name, count in seen.items())}")
    print("\n".join(wrong[:20]))
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main())
