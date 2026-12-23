/* Definitions for the helper names that Mint pseudo-C uses where C has no operator.
 *
 * Put this file before a decompiled function to compile it with Clang or GCC. Every
 * value is a bit pattern in an unsigned integer: `op_fadd32` takes and returns the
 * bits of a float, and a vector is an `__uint128_t` whose lane 0 is the low bits.
 *
 * Suffixes state widths in bits. `op_vadd32` adds 32-bit lanes; `op_inttof32_64`
 * converts a signed 32-bit integer to a 64-bit float.
 *
 * Not modelled: the bits of a NaN result, floating-point status flags and traps, and
 * a rounding mode the program sets. Operations round to nearest unless they name a mode.
 *
 * These names have no definition on purpose, because Mint does not know the value or
 * the target: op_undefined, op_trap, op_tail_transfer, op_unmapped_abi_call,
 * op_abi_hidden_result_pointer, op_abi_stack_argument. In a landing pad,
 * op_exception_object and op_exception_selector are what the unwinder passes in.
 */
#ifndef MINT_PSEUDO_C_H
#define MINT_PSEUDO_C_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
#error "Mint pseudo-C is C, not C++"
#endif

uint64_t op_undefined();

#define MINT_OP static inline __attribute__((unused))

/* ---- floating point ---------------------------------------------------------- */
MINT_OP float op_bits_f32(uint32_t v) { float f; memcpy(&f, &v, 4); return f; }
MINT_OP double op_bits_f64(uint64_t v) { double f; memcpy(&f, &v, 8); return f; }
MINT_OP uint32_t op_f32_bits(float f) { uint32_t v; memcpy(&v, &f, 4); return v; }
MINT_OP uint64_t op_f64_bits(double f) { uint64_t v; memcpy(&v, &f, 8); return v; }

#define MINT_FP(W, SIGN)                                                                                         \
    MINT_OP uint##W##_t op_fadd##W(uint##W##_t a, uint##W##_t b) { return op_f##W##_bits(op_bits_f##W(a) + op_bits_f##W(b)); } \
    MINT_OP uint##W##_t op_fsub##W(uint##W##_t a, uint##W##_t b) { return op_f##W##_bits(op_bits_f##W(a) - op_bits_f##W(b)); } \
    MINT_OP uint##W##_t op_fmul##W(uint##W##_t a, uint##W##_t b) { return op_f##W##_bits(op_bits_f##W(a) * op_bits_f##W(b)); } \
    MINT_OP uint##W##_t op_fdiv##W(uint##W##_t a, uint##W##_t b) { return op_f##W##_bits(op_bits_f##W(a) / op_bits_f##W(b)); } \
    MINT_OP uint##W##_t op_fabs##W(uint##W##_t a) { return a & ~(SIGN); }                                        \
    MINT_OP uint##W##_t op_fneg##W(uint##W##_t a) { return a ^ (SIGN); }                                         \
    MINT_OP bool op_feq##W(uint##W##_t a, uint##W##_t b) { return op_bits_f##W(a) == op_bits_f##W(b); }          \
    MINT_OP bool op_flt##W(uint##W##_t a, uint##W##_t b) { return op_bits_f##W(a) < op_bits_f##W(b); }           \
    MINT_OP bool op_funord##W(uint##W##_t a, uint##W##_t b) { return __builtin_isunordered(op_bits_f##W(a), op_bits_f##W(b)); } \
    /* Packed NZCV in bits 31..28, as an AArch64 floating-point compare sets them. */                            \
    MINT_OP uint32_t op_fcmp##W(uint##W##_t a, uint##W##_t b) {                                                  \
        return op_funord##W(a, b) ? 0x30000000u : op_feq##W(a, b) ? 0x60000000u : op_flt##W(a, b) ? 0x80000000u : 0x20000000u; }
MINT_FP(32, 0x80000000u)
MINT_FP(64, 0x8000000000000000ull)
MINT_OP uint32_t op_fsqrt32(uint32_t a) { return op_f32_bits(__builtin_sqrtf(op_bits_f32(a))); }
/* m: 0 nearest with ties to even, 1 down, 2 up, 3 toward zero, 4 nearest with ties away. */
MINT_OP uint32_t op_fround32(uint32_t a, unsigned m) {
    float v = op_bits_f32(a);
    return op_f32_bits(m == 0 ? __builtin_nearbyintf(v) : m == 1 ? __builtin_floorf(v) : m == 2 ? __builtin_ceilf(v)
                     : m == 3 ? __builtin_truncf(v) : __builtin_roundf(v)); }
MINT_OP uint64_t op_fround64(uint64_t a, unsigned m) {
    double v = op_bits_f64(a);
    return op_f64_bits(m == 0 ? __builtin_nearbyint(v) : m == 1 ? __builtin_floor(v) : m == 2 ? __builtin_ceil(v)
                     : m == 3 ? __builtin_trunc(v) : __builtin_round(v)); }
MINT_OP uint64_t op_fsqrt64(uint64_t a) { return op_f64_bits(__builtin_sqrt(op_bits_f64(a))); }
MINT_OP uint32_t op_ffma32(uint32_t a, uint32_t b, uint32_t c) { return op_f32_bits(__builtin_fmaf(op_bits_f32(a), op_bits_f32(b), op_bits_f32(c))); }
MINT_OP uint64_t op_ffma64(uint64_t a, uint64_t b, uint64_t c) { return op_f64_bits(__builtin_fma(op_bits_f64(a), op_bits_f64(b), op_bits_f64(c))); }
MINT_OP uint64_t op_fconvert32_64(uint32_t a) { return op_f64_bits((double)op_bits_f32(a)); }
MINT_OP uint32_t op_fconvert64_32(uint64_t a) { return op_f32_bits((float)op_bits_f64(a)); }

/* Conversions to integers truncate. Outside the integer range every target answers
 * differently, so the target is part of the name. */
#define MINT_TO_INT(F, I, LIMIT)                                                                                 \
    MINT_OP uint##I##_t op_ftoint##F##_##I##_x86(uint##F##_t a) {                                                \
        double v = (double)op_bits_f##F(a);                                                                      \
        return v > -(LIMIT) - 1 && v < (LIMIT) && (v >= -(LIMIT) || I == 32) ? (uint##I##_t)(int##I##_t)v        \
                                                                             : (uint##I##_t)INT##I##_MIN; }      \
    MINT_OP uint##I##_t op_ftoint##F##_##I##_arm(uint##F##_t a) {                                                \
        double v = (double)op_bits_f##F(a);                                                                      \
        return v != v ? 0 : v >= (LIMIT) ? (uint##I##_t)INT##I##_MAX : v < -(LIMIT) ? (uint##I##_t)INT##I##_MIN : (uint##I##_t)(int##I##_t)v; } \
    MINT_OP uint##I##_t op_ftouint##F##_##I##_arm(uint##F##_t a) {                                               \
        double v = (double)op_bits_f##F(a);                                                                      \
        return v != v || v <= 0 ? 0 : v >= 2 * (LIMIT) ? UINT##I##_MAX : (uint##I##_t)v; }                       \
    MINT_OP uint##I##_t op_ftoint##F##_##I##_riscv(uint##F##_t a) {                                              \
        return op_funord##F(a, a) ? (uint##I##_t)INT##I##_MAX : op_ftoint##F##_##I##_arm(a); }                   \
    MINT_OP uint##I##_t op_ftouint##F##_##I##_riscv(uint##F##_t a) {                                             \
        return op_funord##F(a, a) ? UINT##I##_MAX : op_ftouint##F##_##I##_arm(a); }
MINT_TO_INT(32, 32, 2147483648.0)
MINT_TO_INT(64, 32, 2147483648.0)
MINT_TO_INT(32, 64, 9223372036854775808.0)
MINT_TO_INT(64, 64, 9223372036854775808.0)

#define MINT_FROM_INT(I)                                                                                         \
    MINT_OP uint32_t op_inttof##I##_32(uint##I##_t a) { return op_f32_bits((float)(int##I##_t)a); }              \
    MINT_OP uint64_t op_inttof##I##_64(uint##I##_t a) { return op_f64_bits((double)(int##I##_t)a); }             \
    MINT_OP uint32_t op_uinttof##I##_32(uint##I##_t a) { return op_f32_bits((float)a); }                         \
    MINT_OP uint64_t op_uinttof##I##_64(uint##I##_t a) { return op_f64_bits((double)a); }
MINT_FROM_INT(32)
MINT_FROM_INT(64)

/* ---- 128-bit vectors --------------------------------------------------------- */
MINT_OP __uint128_t op_vload(uint64_t address) { __uint128_t v; memcpy(&v, (const void *)(uintptr_t)address, 16); return v; }
MINT_OP void op_vstore(uint64_t address, __uint128_t v) { memcpy((void *)(uintptr_t)address, &v, 16); }

#define MINT_LANES(W, EXPRESSION)                                                                                \
    {                                                                                                            \
        __uint128_t r = 0;                                                                                       \
        for (unsigned n = 0; n < 128; n += W) {                                                                  \
            uint##W##_t x = (uint##W##_t)(a >> n), y = (uint##W##_t)(b >> n);                                    \
            (void)x; (void)y;                                                                                    \
            r |= (__uint128_t)(uint##W##_t)(EXPRESSION) << n;                                                    \
        }                                                                                                        \
        return r;                                                                                                \
    }
#define MINT_VECTOR(W)                                                                                           \
    MINT_OP __uint128_t op_vadd##W(__uint128_t a, __uint128_t b) MINT_LANES(W, x + y)                            \
    MINT_OP __uint128_t op_vsub##W(__uint128_t a, __uint128_t b) MINT_LANES(W, x - y)                            \
    MINT_OP __uint128_t op_vmul##W(__uint128_t a, __uint128_t b) MINT_LANES(W, (uint64_t)x * y)                  \
    MINT_OP __uint128_t op_vcmpeq##W(__uint128_t a, __uint128_t b) MINT_LANES(W, x == y ? ~(uint##W##_t)0 : 0)   \
    MINT_OP __uint128_t op_vcmpgts##W(__uint128_t a, __uint128_t b) MINT_LANES(W, (int##W##_t)x > (int##W##_t)y ? ~(uint##W##_t)0 : 0) \
    MINT_OP __uint128_t op_vminu##W(__uint128_t a, __uint128_t b) MINT_LANES(W, x < y ? x : y)                   \
    MINT_OP __uint128_t op_vmaxu##W(__uint128_t a, __uint128_t b) MINT_LANES(W, x > y ? x : y)                   \
    MINT_OP __uint128_t op_vmins##W(__uint128_t a, __uint128_t b) MINT_LANES(W, (int##W##_t)x < (int##W##_t)y ? x : y) \
    MINT_OP __uint128_t op_vmaxs##W(__uint128_t a, __uint128_t b) MINT_LANES(W, (int##W##_t)x > (int##W##_t)y ? x : y) \
    /* One count for every lane. A count past the width shifts everything out. */                                \
    MINT_OP __uint128_t op_vshl##W(__uint128_t a, uint64_t count) { __uint128_t b = 0; MINT_LANES(W, count >= W ? 0 : (uint64_t)x << count) }\
    MINT_OP __uint128_t op_vshru##W(__uint128_t a, uint64_t count) { __uint128_t b = 0; MINT_LANES(W, count >= W ? 0 : x >> count) }\
    MINT_OP __uint128_t op_vshrs##W(__uint128_t a, uint64_t count) { __uint128_t b = 0; MINT_LANES(W, (int##W##_t)x >> (count >= W ? W - 1 : count)) }\
    /* A lane of b where the top bit of the mask lane is set, else the lane of a. */                             \
    MINT_OP __uint128_t op_vselect##W(__uint128_t a, __uint128_t b, __uint128_t mask)                            \
        MINT_LANES(W, (mask >> (n + W - 1)) & 1 ? y : x)                                                         \
    MINT_OP __uint128_t op_vinsert##W(__uint128_t a, uint64_t v, unsigned lane) {                                \
        return (a & ~((__uint128_t)(uint##W##_t)~(uint##W##_t)0 << (lane * W))) | (__uint128_t)(uint##W##_t)v << (lane * W); } \
    MINT_OP uint##W##_t op_vextract##W(__uint128_t a, unsigned lane) { return (uint##W##_t)(a >> (lane * W)); }  \
    MINT_OP __uint128_t op_vsplat##W(uint64_t v) { __uint128_t a = 0, b = 0; MINT_LANES(W, v) }
MINT_VECTOR(8)
MINT_VECTOR(16)
MINT_VECTOR(32)
MINT_VECTOR(64)

/* Widen the low half: lanes of W bits become lanes of D = 2W bits. */
#define MINT_WIDEN(W, D)                                                                                         \
    MINT_OP __uint128_t op_vextendu##W(__uint128_t a) {                                                          \
        __uint128_t r = 0; for (unsigned n = 0; n < 64; n += W) r |= (__uint128_t)(uint##W##_t)(a >> n) << (2 * n); return r; } \
    MINT_OP __uint128_t op_vextends##W(__uint128_t a) {                                                          \
        __uint128_t r = 0; for (unsigned n = 0; n < 64; n += W) r |= (__uint128_t)(uint##D##_t)(int##W##_t)(a >> n) << (2 * n); return r; }
MINT_WIDEN(8, 16)
MINT_WIDEN(16, 32)
MINT_WIDEN(32, 64)
/* Signed W-bit lanes of a, then of b, clamped to half the width. */
#define MINT_NARROW(W, H)                                                                                        \
    MINT_OP __uint128_t op_vpacks##W(__uint128_t a, __uint128_t b) {                                             \
        __uint128_t r = 0; for (unsigned n = 0; n < 256; n += W) { int##W##_t v = (int##W##_t)((n < 128 ? a : b) >> (n & 127)); \
            v = v > INT##H##_MAX ? INT##H##_MAX : v < INT##H##_MIN ? INT##H##_MIN : v; r |= (__uint128_t)(uint##H##_t)v << (n / 2); } return r; } \
    MINT_OP __uint128_t op_vpacku##W(__uint128_t a, __uint128_t b) {                                             \
        __uint128_t r = 0; for (unsigned n = 0; n < 256; n += W) { int##W##_t v = (int##W##_t)((n < 128 ? a : b) >> (n & 127)); \
            v = v > (int##W##_t)UINT##H##_MAX ? (int##W##_t)UINT##H##_MAX : v < 0 ? 0 : v; r |= (__uint128_t)(uint##H##_t)v << (n / 2); } return r; }
MINT_NARROW(16, 8)
MINT_NARROW(32, 16)
/* Full products of the even 32-bit lanes. */
MINT_OP __uint128_t op_vmulwideu32(__uint128_t a, __uint128_t b) MINT_LANES(64, (uint64_t)(uint32_t)x * (uint32_t)y)
MINT_OP __uint128_t op_vmulwides32(__uint128_t a, __uint128_t b) MINT_LANES(64, (int64_t)(int32_t)x * (int32_t)y)
/* Two control bits pick the source lane for each 32-bit lane. */
MINT_OP __uint128_t op_vpermute32(__uint128_t a, uint64_t control) {
    __uint128_t r = 0;
    for (unsigned n = 0; n < 4; ++n) r |= (__uint128_t)(uint32_t)(a >> (((control >> (2 * n)) & 3) * 32)) << (n * 32);
    return r;
}
/* Byte n of the result is byte index[n] of b:a (a holds 0 to 15), or 0 from 32 up. */
MINT_OP __uint128_t op_vshuffle8(__uint128_t a, __uint128_t b, __uint128_t index) {
    __uint128_t r = 0;
    for (unsigned n = 0; n < 128; n += 8) {
        uint8_t from = (uint8_t)(index >> n);
        if (from < 32) r |= (__uint128_t)(uint8_t)((from < 16 ? a : b) >> ((from & 15) * 8)) << n;
    }
    return r;
}
MINT_OP __uint128_t op_vbit(__uint128_t a, __uint128_t b, __uint128_t mask) { return (a & ~mask) | (b & mask); }
MINT_OP __uint128_t op_vbif(__uint128_t a, __uint128_t b, __uint128_t mask) { return (a & mask) | (b & ~mask); }

/* ---- calling convention views ------------------------------------------------- */
/* The bits of a float or double argument, and the float or double held by bits. */
#define op_abi_fp_bits(value, bytes)                                                                             \
    __builtin_choose_expr((bytes) == 4, op_f32_bits((float)(value)), op_f64_bits((double)(value)))
#define op_abi_result_bits(value, bytes) op_abi_fp_bits(value, bytes)
#define op_abi_float_argument(bits, bytes)                                                                       \
    __builtin_choose_expr((bytes) == 4, op_bits_f32((uint32_t)(bits)), op_bits_f64((uint64_t)(bits)))
#define op_abi_float_result(bits, bytes) op_abi_float_argument(bits, bytes)
/* `bytes` little-endian bytes at `offset` of an lvalue. */
#define op_abi_piece(value, offset, bytes)                                                                       \
    ({ uint64_t mint_piece = 0; memcpy(&mint_piece, (const char *)&(value) + (offset), (bytes)); mint_piece; })

#endif
