#include "mint/interp/float80.h"

#include <algorithm>
#include <cstring>

namespace mint::float80 {
namespace {

constexpr u64 kLeading = u64{1} << 63;
constexpr int kBias = 16383 + 63;  // Of the exponent when the significand is an integer.
constexpr Bits kNan = Bits{0xffff} << 64 | kLeading | kLeading >> 1;

struct Number {
    enum Kind { kFinite, kInfinite, kNone } kind = kFinite;
    bool negative = false;
    int exponent = 0;     // The value is significand * 2^exponent.
    u64 significand = 0;
};

Number unpack(Bits value) {
    Number number;
    number.significand = static_cast<u64>(value);
    number.negative = (value >> 79 & 1) != 0;
    const int field = static_cast<int>(value >> 64 & 0x7fff);
    if (field == 0x7fff) number.kind = number.significand == kLeading ? Number::kInfinite : Number::kNone;
    else if (field != 0 && number.significand < kLeading) number.kind = Number::kNone;
    number.exponent = std::max(field, 1) - kBias;
    return number;
}

unsigned length(Bits value) {
    const u64 high = static_cast<u64>(value >> 64), low = static_cast<u64>(value);
    return high ? 128 - unsigned(__builtin_clzll(high)) : low ? 64 - unsigned(__builtin_clzll(low)) : 0;
}

/// Rounds significand * 2^exponent to `digits` bits, and to fewer below the lowest exponent. `rest` says
/// that something smaller than the last bit was already cut off; at least two more bits are there then.
Bits rounded(Bits significand, int* exponent, bool rest, unsigned digits, int lowest) {
    const int shift = std::max(static_cast<int>(length(significand)) - static_cast<int>(digits), lowest - *exponent);
    if (shift <= 0) return significand;
    *exponent += shift;
    if (shift > 128) return 0;
    const Bits half = Bits{1} << (shift - 1), low = significand & (half | (half - 1));
    Bits kept = shift == 128 ? 0 : significand >> shift;
    if (low > half || (low == half && (rest || (kept & 1)))) ++kept;
    if (kept >> digits) { kept >>= 1; ++*exponent; }
    return kept;
}

Bits pack(bool negative, Bits significand, int exponent, bool rest = false) {
    const Bits sign = Bits{negative} << 79;
    significand = rounded(significand, &exponent, rest, 64, 1 - kBias);
    if (significand == 0) return sign;
    const int left = std::min(64 - static_cast<int>(length(significand)), exponent - (1 - kBias));
    significand <<= left;
    const int field = exponent - left + kBias;
    if (field >= 0x7fff) return sign | Bits{0x7fff} << 64 | kLeading;
    return sign | (significand & kLeading ? Bits(static_cast<unsigned>(field)) << 64 : 0) | significand;
}

/// The bits of an IEEE number with `digits` bits in the significand and `exponents` in the exponent.
u64 narrow(Bits value, unsigned digits, unsigned exponents) {
    const Number number = unpack(value);
    const u64 sign = u64{number.negative} << (digits - 1 + exponents), most = (u64{1} << exponents) - 1;
    const u64 infinite = sign | most << (digits - 1);
    if (number.kind == Number::kInfinite) return infinite;
    if (number.kind == Number::kNone) return infinite | u64{1} << (digits - 2) | (number.significand << 1 >> (65 - digits));
    const int bias = static_cast<int>(most >> 1) + static_cast<int>(digits) - 1;
    int exponent = number.exponent;
    Bits significand = rounded(number.significand, &exponent, false, digits, 1 - bias);
    if (significand == 0) return sign;
    const int left = std::min(static_cast<int>(digits) - static_cast<int>(length(significand)), exponent - (1 - bias));
    significand <<= left;
    const u64 leading = u64{1} << (digits - 1), whole = static_cast<u64>(significand);
    const int field = exponent - left + bias;
    if (field >= static_cast<int>(most)) return infinite;
    return sign | (whole & leading ? static_cast<u64>(field) << (digits - 1) : 0) | (whole & (leading - 1));
}

/// Orders all numbers. Both zeros are the same.
__int128 order(Bits value) {
    const Number number = unpack(value);
    const Bits size = pack(false, number.kind == Number::kFinite ? number.significand : 0, number.exponent);
    const __int128 key = static_cast<__int128>(number.kind == Number::kInfinite ? absolute(value) : size);
    return number.negative ? -key : key;
}

}  // namespace

bool isNan(Bits value) { return unpack(value).kind == Number::kNone; }

Bits fromDouble(u64 bits) {
    const u64 fraction = bits & ((u64{1} << 52) - 1);
    const int field = static_cast<int>(bits >> 52 & 0x7ff);
    const bool negative = bits >> 63;
    if (field == 0x7ff) return Bits{negative} << 79 | Bits{0x7fff} << 64 | kLeading | (fraction ? kLeading >> 1 | fraction << 11 : 0);
    return pack(negative, field ? fraction | u64{1} << 52 : fraction, std::max(field, 1) - 1075);
}

Bits fromFloat(u32 bits) {
    const u64 fraction = bits & ((u32{1} << 23) - 1);
    const int field = static_cast<int>(bits >> 23 & 0xff);
    const bool negative = bits >> 31;
    if (field == 0xff) return Bits{negative} << 79 | Bits{0x7fff} << 64 | kLeading | (fraction ? kLeading >> 1 | fraction << 40 : 0);
    return pack(negative, field ? fraction | u64{1} << 23 : fraction, std::max(field, 1) - 150);
}

u64 toDouble(Bits value) { return narrow(value, 53, 11); }
u32 toFloat(Bits value) { return static_cast<u32>(narrow(value, 24, 8)); }

Bits fromInteger(i64 value) {
    return pack(value < 0, value < 0 ? ~static_cast<u64>(value) + 1 : static_cast<u64>(value), 0);
}

bool toInteger(Bits value, unsigned bytes, u64* integer) {
    const Number number = unpack(value);
    if (number.kind != Number::kFinite || (number.significand != 0 && number.exponent > 0)) return false;
    const u64 whole = number.exponent <= -64 ? 0 : number.significand >> -std::min(number.exponent, 0);
    const u64 limit = u64{1} << (bytes * 8 - 1);
    if (whole > limit - !number.negative) return false;
    *integer = (number.negative ? ~whole + 1 : whole) & (limit | (limit - 1));
    return true;
}

Bits add(Bits a, Bits b) {
    Number x = unpack(a), y = unpack(b);
    if (x.kind == Number::kNone || y.kind == Number::kNone) return kNan;
    if (x.kind == Number::kInfinite || y.kind == Number::kInfinite)
        return x.kind == y.kind && x.negative != y.negative ? kNan : x.kind == Number::kInfinite ? a : b;
    if (x.significand == 0 && y.significand == 0) return pack(x.negative && y.negative, 0, 0);
    if (x.significand == 0) return b;
    if (y.significand == 0) return a;
    if (x.exponent < y.exponent) std::swap(x, y);
    // Room for the carry above, and for more digits than the result has below.
    const int distance = x.exponent - y.exponent;
    const Bits larger = Bits{x.significand} << 62, whole = Bits{y.significand} << 62;
    const Bits smaller = distance >= 128 ? 0 : whole >> distance;
    const bool rest = distance >= 128 || smaller << distance != whole;
    if (x.negative == y.negative) return pack(x.negative, larger + smaller, x.exponent - 62, rest);
    if (larger < smaller) return pack(y.negative, smaller - larger, x.exponent - 62);
    const Bits difference = larger - smaller - rest;
    return pack(difference != 0 && x.negative, difference, x.exponent - 62, rest);
}

Bits multiply(Bits a, Bits b) {
    const Number x = unpack(a), y = unpack(b);
    const bool negative = x.negative != y.negative;
    if (x.kind == Number::kNone || y.kind == Number::kNone) return kNan;
    if (x.kind == Number::kInfinite || y.kind == Number::kInfinite) {
        const bool zero = (x.kind == Number::kFinite && x.significand == 0) || (y.kind == Number::kFinite && y.significand == 0);
        return zero ? kNan : Bits{negative} << 79 | Bits{0x7fff} << 64 | kLeading;
    }
    return pack(negative, Bits{x.significand} * y.significand, x.exponent + y.exponent);
}

Bits divide(Bits a, Bits b) {
    Number x = unpack(a), y = unpack(b);
    const bool negative = x.negative != y.negative;
    const Bits infinite = Bits{negative} << 79 | Bits{0x7fff} << 64 | kLeading;
    if (x.kind == Number::kNone || y.kind == Number::kNone) return kNan;
    if (x.kind == Number::kInfinite) return y.kind == Number::kInfinite ? kNan : infinite;
    if (y.kind == Number::kInfinite) return pack(negative, 0, 0);
    if (y.significand == 0) return x.significand == 0 ? kNan : infinite;
    if (x.significand == 0) return pack(negative, 0, 0);
    for (Number* number : {&x, &y}) {
        const int left = __builtin_clzll(number->significand);
        number->significand <<= left;
        number->exponent -= left;
    }
    // Two steps, for twice as many digits as the result has.
    const Bits first = Bits{x.significand} << 64;
    const Bits second = first % y.significand << 62;
    return pack(negative, (first / y.significand << 62) + second / y.significand, x.exponent - y.exponent - 126, second % y.significand != 0);
}

Bits squareRoot(Bits value) {
    Number x = unpack(value);
    if (x.kind == Number::kNone) return kNan;
    if (x.kind == Number::kFinite && x.significand == 0) return value;
    if (x.negative) return kNan;
    if (x.kind == Number::kInfinite) return value;
    const int left = __builtin_clzll(x.significand);
    x.significand <<= left;
    x.exponent -= left;
    const int shift = x.exponent % 2 == 0 ? 64 : 63;
    const Bits square = Bits{x.significand} << shift;
    u64 root = 0;
    for (int bit = 63; bit >= 0; --bit) {
        const u64 next = root | u64{1} << bit;
        if (Bits{next} * next <= square) root = next;
    }
    // The next root is nearer when the rest is larger than the root: (r + 1/2)^2 = r^2 + r + 1/4.
    return pack(false, Bits{root} + (square - Bits{root} * root > root), (x.exponent - shift) / 2);
}

Bits round(Bits value, unsigned mode) {
    const Number x = unpack(value);
    if (x.kind == Number::kNone) return kNan;
    if (x.kind == Number::kInfinite || x.exponent >= 0) return value;
    const int shift = -x.exponent;
    u64 whole = shift >= 64 ? 0 : x.significand >> shift;
    // The part behind the point, as a fraction of 2^65. What lies below that is only "more than nothing".
    const Bits part = shift > 65 ? x.significand != 0 : (Bits{x.significand} << (65 - shift)) & ((Bits{1} << 65) - 1), half = Bits{1} << 64;
    bool up = false;
    if (mode == 0) up = part > half || (part == half && (whole & 1));
    else if (mode == 1) up = x.negative && part != 0;
    else if (mode == 2) up = !x.negative && part != 0;
    else if (mode == 4) up = part >= half;
    return pack(x.negative, Bits{whole} + up, 0);
}

bool equal(Bits a, Bits b) { return !isNan(a) && !isNan(b) && order(a) == order(b); }
bool less(Bits a, Bits b) { return !isNan(a) && !isNan(b) && order(a) < order(b); }

}  // namespace mint::float80
