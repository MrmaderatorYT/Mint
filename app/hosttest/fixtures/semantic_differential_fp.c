/* Floating-point and vector functions for semantic_differential_test.py (ISA-03).
 *
 * Both sides are built with -ffp-contract=off, so every operation rounds once, and
 * loops over arrays are written to be vectorized at -O2 and -O3. */
#include <stdint.h>

#ifndef EXPORT
#define EXPORT __attribute__((visibility("default"), noinline))
#endif

// scalar arithmetic: signed zero, infinities, NaN, subnormals, rounding
EXPORT float f32_arithmetic(float a, float b) { return (a + b) * (a - b) - a * 0.1f; }
EXPORT double f64_arithmetic(double a, double b) { return (a + b) * (a - b) - a * 0.1; }
EXPORT float f32_divide(float a, float b) { return a / b; }
EXPORT double f64_divide(double a, double b) { return a / b; }
EXPORT double f64_negate(double a, double b) { return a < b ? -a : __builtin_fabs(b); }
EXPORT float f32_negate(float a, float b) { return a < b ? -a : __builtin_fabsf(b); }
EXPORT float f32_root(float a, float b) { return __builtin_sqrtf(__builtin_fabsf(a)) + b; }
// ordered and unordered comparisons
EXPORT uint32_t f64_compare(double a, double b) {
    return (uint32_t)(a < b) | (uint32_t)(a <= b) << 1 | (uint32_t)(a > b) << 2 | (uint32_t)(a >= b) << 3 |
           (uint32_t)(a == b) << 4 | (uint32_t)(a != b) << 5 | (uint32_t)__builtin_isunordered(a, b) << 6 |
           (uint32_t)!(a < b) << 7;
}
EXPORT uint32_t f32_branches(float a, float b) {
    if (a != a) return 1;
    if (!(a > b)) return b == 0 ? 2 : 3;
    return a > 100 && b < -1 ? 4 : 5;
}
// conversions
EXPORT double f32_widen(float a, float b) { return (double)a * b; }
EXPORT float f64_narrow(double a, double b) { return (float)a + (float)b; }
EXPORT float i32_to_f32(int32_t a, int32_t b) { return (float)a - (float)(uint32_t)b; }
EXPORT double i64_to_f64(int64_t a, int64_t b) { return (double)a + (double)(uint64_t)b; }
EXPORT int32_t f64_to_i32(double a, double b) { return a > -2e9 && a < 2e9 ? (int32_t)a : (b > 0 && b < 9e18 ? (int32_t)(int64_t)b : 7); }
// calls with floating arguments and a mixed register order
EXPORT double f64_mixed(uint32_t i, double a, float b, uint64_t j) { return a * i - b + (double)(uint32_t)j; }
EXPORT double f64_call(double a, double b) { return f64_mixed(3, a, (float)b, 9) + b; }
EXPORT double tail_f64(double a, double b) { return a < b ? f64_call(b, a) : f64_mixed(7, b, (float)a, 1); }
EXPORT double joined_f64(double a, double b) {
    if (a < b) a = b * 0.5;
    return f64_mixed(3, a, (float)b, 9) + 1.0;
}
EXPORT float f32_smaller(float a, float b);
EXPORT float tail_f32(float a, float b) { return f32_smaller(b * 2.0f, a); }
// memory and vectors
EXPORT void f32_axpy(float *p, float *q, uint32_t n) { for (uint32_t i = 0; i < (n & 15); ++i) p[i] = p[i] * 0.5f + q[i]; }
EXPORT void f64_scale(double *p, double *q, uint32_t n) { for (uint32_t i = 0; i < (n & 7); ++i) p[i] = q[i] / 3.0 - p[i]; }
EXPORT void f32_from_int(float *p, int32_t *q, uint32_t n) { for (uint32_t i = 0; i < (n & 15); ++i) p[i] = (float)q[i]; }
EXPORT void f64_from_f32(double *p, float *q, uint32_t n) { for (uint32_t i = 0; i < (n & 7); ++i) p[i] = q[i]; }
EXPORT uint32_t sum_bytes(uint8_t *p, uint8_t *q, uint32_t n) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < (n & 63); ++i) s += p[i] * q[i];
    return s;
}
EXPORT uint32_t sum_words(uint32_t *p, uint32_t *q, uint32_t n) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < (n & 15); ++i) s += p[i] ^ (q[i] >> 3);
    return s;
}
EXPORT int32_t sum_signed_halves(int16_t *p, int16_t *q, uint32_t n) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < (n & 31); ++i) s += (uint32_t)((int32_t)p[i] * q[i]);
    return (int32_t)s;
}
EXPORT uint64_t sum_wide(uint32_t *p, uint32_t *q, uint32_t n) {
    uint64_t s = 0;
    for (uint32_t i = 0; i < (n & 15); ++i) s += (uint64_t)p[i] * q[i];
    return s;
}
EXPORT void max_bytes(uint8_t *p, uint8_t *q, uint32_t n) { for (uint32_t i = 0; i < (n & 63); ++i) p[i] = p[i] > q[i] ? p[i] : q[i]; }
EXPORT void min_words(int32_t *p, int32_t *q, uint32_t n) { for (uint32_t i = 0; i < (n & 15); ++i) p[i] = p[i] < q[i] ? p[i] : q[i]; }
EXPORT void select_words(int32_t *p, int32_t *q, uint32_t n) { for (uint32_t i = 0; i < (n & 15); ++i) p[i] = (int32_t)(p[i] > 9 ? (uint32_t)q[i] * 3 : 0 - (uint32_t)p[i]); }
EXPORT void narrow_halves(uint8_t *p, uint16_t *q, uint32_t n) { for (uint32_t i = 0; i < (n & 31); ++i) p[i] = (uint8_t)(q[i] >> 4); }
EXPORT void widen_bytes(uint32_t *p, uint8_t *q, uint32_t n) { for (uint32_t i = 0; i < (n & 15); ++i) p[i] = q[i] * 5u + 1; }
EXPORT void shift_halves(uint16_t *p, int16_t *q, uint32_t n) { for (uint32_t i = 0; i < (n & 31); ++i) p[i] = (uint16_t)((q[i] >> 2) + (p[i] << 3)); }
EXPORT uint32_t count_equal(uint8_t *p, uint8_t *q, uint32_t n) {
    uint32_t s = 0;
    for (uint32_t i = 0; i < (n & 63); ++i) s += p[i] == q[i];
    return s;
}
EXPORT void copy_reverse(uint32_t *p, uint32_t *q, uint32_t n) { for (uint32_t i = 0; i < (n & 15); ++i) p[i] = q[15 - i]; }
typedef uint32_t v4u32 __attribute__((vector_size(16), aligned(4)));
typedef uint8_t v16u8 __attribute__((vector_size(16), aligned(1)));
typedef float v4f32 __attribute__((vector_size(16), aligned(4)));
EXPORT void shuffle_words(uint32_t *p, uint32_t *q, uint32_t n) {
    v4u32 a = *(v4u32 *)p, b = *(v4u32 *)q;
    v4u32 c = __builtin_shufflevector(a, b, 0, 4, 1, 5), d = __builtin_shufflevector(a, b, 3, 2, 7, 0);
    *(v4u32 *)p = c + d * n;
    *(v4u32 *)q = __builtin_shufflevector(a, b, 1, 3, 5, 7) ^ (a > b);
}
EXPORT void shuffle_bytes(uint8_t *p, uint8_t *q, uint32_t n) {
    v16u8 a = *(v16u8 *)p, b = *(v16u8 *)q;
    v16u8 c = __builtin_shufflevector(a, b, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23);
    v16u8 d = __builtin_shufflevector(a, b, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20);
    *(v16u8 *)p = c + d;
    *(v16u8 *)q = __builtin_shufflevector(a, a, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0) - (uint8_t)n;
}
EXPORT float dot4(float *p, float *q, uint32_t n) {
    v4f32 v = *(v4f32 *)p * *(v4f32 *)q;
    return v[0] + v[1] * (float)n - v[2] / v[3];
}
EXPORT void interleave_upper(uint8_t *p, uint8_t *q, uint32_t n) {
    v16u8 a = *(v16u8 *)p, b = *(v16u8 *)q;
    v16u8 c = __builtin_shufflevector(a, b, 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31);
    v16u8 d = __builtin_shufflevector(a, b, 0, 16, 2, 18, 4, 20, 6, 22, 8, 24, 10, 26, 12, 28, 14, 30);
    *(v16u8 *)p = c ^ (d + (uint8_t)n);
    *(v16u8 *)q = __builtin_shufflevector(a, b, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 31);
}
// the second operand answers for a NaN and for zeros of either sign
EXPORT float f32_smaller(float a, float b) { return a < b ? a : b; }
EXPORT double f64_larger(double a, double b) { return a > b ? a : b; }
EXPORT double f64_unless_less(double a, double b) { return !(a < b) ? a + 1 : b; }
EXPORT void f32_smallest(float *p, float *q, uint32_t n) { for (uint32_t i = 0; i < (n & 15); ++i) p[i] = p[i] < q[i] ? p[i] : q[i]; }
EXPORT void f32_masks(float *p, float *q, uint32_t n) {
    for (uint32_t i = 0; i < (n & 15); ++i) p[i] = p[i] != q[i] ? (!(p[i] <= q[i]) ? q[i] : 3.0f) : -p[i];
}
#if defined(__x86_64__)
#define ROUNDING __attribute__((target("sse4.1")))
#else
#define ROUNDING
#endif
EXPORT ROUNDING double f64_round_modes(double a, double b) {
    return __builtin_floor(a) + __builtin_ceil(b) * 0.5 - __builtin_trunc(a) * 0.25 + __builtin_rint(b);
}
EXPORT ROUNDING float f32_round_modes(float a, float b) {
    return a < b ? __builtin_floorf(a) - __builtin_ceilf(b) : __builtin_rintf(a) - __builtin_truncf(b);
}
EXPORT ROUNDING int64_t f64_floor_to_i64(double a, double b) {
    double low = __builtin_floor(a), high = __builtin_ceil(b);
    return (low > -4e15 && low < 4e15 ? (int64_t)low : 5) - (high > -4e15 && high < 4e15 ? (int64_t)high : 9);
}
EXPORT double i64_fixed_point(int64_t a, int64_t b) { return (double)a * 0.0625 + (double)(int32_t)b * 0.001953125; }
EXPORT int32_t f64_to_fixed_point(double a, double b) {
    return (a > -1e6 && a < 1e6 ? (int32_t)(a * 64.0) : 1) + (b > 0 && b < 1e6 ? (int32_t)(uint32_t)(b * 8.0) : 2);
}
EXPORT ROUNDING void f32_floor_all(float *p, float *q, uint32_t n) { for (uint32_t i = 0; i < (n & 31); ++i) p[i] = __builtin_floorf(q[i]) + __builtin_ceilf(p[i]); }
struct pair { uint64_t a, b; };
EXPORT uint64_t load_pair(struct pair *p, struct pair *q, uint32_t n) {
    struct pair t = *p, u = *q;
    *p = (struct pair){u.b, t.a + n};
    return t.a * 3 + t.b + u.a;
}
