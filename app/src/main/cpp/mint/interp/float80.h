#pragma once

#include "mint/base/types.h"

namespace mint::float80 {

/// The number in a register of the x87: a significand of 64 bits with its leading one, an exponent
/// of 15 bits and the sign. It is computed here in integers, because the `long double` of the host
/// can be another format. Results round to the nearest number, with ties to even.
using Bits = unsigned __int128;

/// True for anything the processor does not take as a number. Operations without a result give one.
bool isNan(Bits value);

Bits fromDouble(u64 bits);
u64 toDouble(Bits value);
Bits fromFloat(u32 bits);
u32 toFloat(Bits value);
Bits fromInteger(i64 value);
/// Without the part behind the point. False when the number does not fit a signed integer of `bytes`.
bool toInteger(Bits value, unsigned bytes, u64* integer);

Bits add(Bits a, Bits b);
Bits multiply(Bits a, Bits b);
Bits divide(Bits a, Bits b);
Bits squareRoot(Bits value);
/// The modes of kFloatRound.
Bits round(Bits value, unsigned mode);
bool equal(Bits a, Bits b);
bool less(Bits a, Bits b);

inline Bits negate(Bits value) { return value ^ Bits{1} << 79; }
inline Bits absolute(Bits value) { return value & ~(Bits{1} << 79); }

}  // namespace mint::float80
