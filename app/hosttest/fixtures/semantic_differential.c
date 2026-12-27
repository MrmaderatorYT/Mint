// QA-06: one function per semantic hazard. The same source is compiled for the
// analyzed targets, decompiled by Mint, and compiled for the host as the oracle.
// `EXPORT` keeps a function out of line, so each one is analyzed on its own.
#include <stdint.h>

#ifndef EXPORT
#define EXPORT __attribute__((noinline, visibility("default")))
#endif

// branch / phi
EXPORT uint32_t branch_phi(uint32_t a, uint32_t b) {
    uint32_t r;
    if (a > b) r = a - b; else if (a == b) r = 7; else r = b * 3;
    return r ^ (a & 1 ? b : a);
}
EXPORT uint32_t short_circuit(uint32_t a, uint32_t b) {
    if ((a > 10 && b < 20) || (a == b && a != 3)) return a + 1;
    return b - 1;
}
EXPORT uint32_t swap_phi(uint32_t a, uint32_t b) {
    uint32_t x = a, y = b, n = (a & 7) + 1;
    while (n--) { uint32_t t = x; x = y; y = t + 1; }
    return x * 31 + y;
}
// loops
EXPORT uint32_t loop_nested(uint32_t a, uint32_t b) {
    uint32_t sum = 0;
    for (uint32_t i = 0; i < (a & 7); ++i)
        for (uint32_t j = i; j < (b & 7); ++j) { if (j == 5) continue; sum = sum * 3 + i * j; }
    return sum;
}
EXPORT uint32_t loop_exits(uint32_t a, uint32_t b) {
    uint32_t n = 0;
    do {
        if (a == 1) return n;
        if (n > 40) break;
        a = (a & 1) ? a * 3 + 1 : a / 2;
        ++n;
    } while (a != b);
    return n + 1000;
}
// switch edges
EXPORT uint32_t switch_dense(uint32_t a, uint32_t b) {
    switch (a & 15) {
        case 0: return b;
        case 1: b += 11;  // fall through
        case 2: b ^= 3; break;
        case 3: case 4: b *= 5; break;
        case 5: return b >> 3;
        case 6: b -= 9; break;
        case 9: b = ~b; break;
        default: b |= 1;
    }
    return b + 2;
}
EXPORT uint32_t switch_sparse(uint32_t a, uint32_t b) {
    switch (a) {
        case 1: return b + 1;
        case 100: return b * 2;
        case 5000: return b ^ 9;
        case 0x80000000u: return b - 4;
        case 0xffffffffu: return b / 3;
        default: return 17;
    }
}
// signed widths
EXPORT int32_t signed_widths(int32_t a, int32_t b) {
    int8_t c = (int8_t)a; int16_t s = (int16_t)b;
    return (c >> 2) + (s < c ? s : c) - (int32_t)(uint8_t)b;
}
EXPORT int64_t signed_wide(int64_t a, int32_t b) {
    return (a >> 5) + (int64_t)b * 7 - (a < b ? 3 : 4);
}
EXPORT int32_t signed_divide(int32_t a, int32_t b) {
    if (b == 0 || (a == INT32_MIN && b == -1)) return 77;
    return (int32_t)((uint32_t)(a / b) * 16u + (uint32_t)(a % b) + (uint32_t)(a / 7));
}
EXPORT uint32_t compare_mix(int32_t a, uint32_t b) {
    return (uint32_t)(a < 0) | (uint32_t)((uint32_t)a < b) << 1 | (uint32_t)(a >= (int32_t)b) << 2;
}
#ifdef __SIZEOF_INT128__
EXPORT uint64_t multiply_high(uint64_t a, uint64_t b) {
    return (uint64_t)(((unsigned __int128)a * b) >> 64) + a * b;
}
#endif
// ABI exhaustion and spills
EXPORT uint64_t many_arguments(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                               uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j) {
    return a + b * 2 + c * 3 + d * 5 + e * 7 + f * 11 + g * 13 + h * 17 + i * 19 + j * 23;
}
EXPORT uint64_t calls_many(uint64_t a, uint64_t b) {
    uint64_t kept = a ^ b;
    uint64_t r = many_arguments(a, b, a + 1, b + 1, a + 2, b + 2, a + 3, b + 3, a * 3, b * 5);
    return r - kept;
}
// stack parameters that outlive a call, change, or have their address taken
EXPORT __attribute__((noinline)) void bump(uint64_t *p, uint64_t by) { *p += by; }
EXPORT uint64_t stack_after_call(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                                 uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j) {
    uint64_t r = calls_many(a, b + h);
    return r + c * d + e * f + g + i * 3 + j;
}
EXPORT uint64_t stack_changed(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                              uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j) {
    bump(&j, a);
    if (b & 1) i ^= calls_many(c, d);
    bump(&i, j);
    return i * 3 + j + e + f + g + h;
}
// the frame is gone, but the arguments of the callee lie in the caller's own argument area
EXPORT uint64_t tail_stack_same(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                                uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j) {
    return many_arguments(b, a, c, d, e, f, g, h, i, j);
}
EXPORT uint64_t tail_stack_moved(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e,
                                 uint64_t f, uint64_t g, uint64_t h, uint64_t i, uint64_t j) {
    if (a & 1) return many_arguments(a, b, c, d, e, f, h, g, j, i);
    return many_arguments(j, b, c, d, e, f, g, h, i ^ a, 7);
}
EXPORT uint64_t spill_across(uint64_t a, uint64_t b) {
    uint64_t v0 = a * 3, v1 = b * 5, v2 = a ^ b, v3 = a + b, v4 = a - b, v5 = a & b, v6 = a | b;
    uint64_t r = calls_many(a, b);
    return r + v0 * 2 + v1 * 3 + v2 * 5 + v3 * 7 + v4 * 11 + v5 * 13 + v6 * 17;
}
// alias
EXPORT uint32_t alias_words(uint32_t *p, uint32_t *q) {
    uint32_t first = *p; *q = first + 5; return first * 10 + *p;
}
EXPORT uint32_t alias_bytes(uint32_t *p, uint8_t *q) {
    *p = 0x11223344; q[1] = 0xAA; return *p;
}
EXPORT void array_shift(uint32_t *p, uint32_t n) {
    for (uint32_t i = 0; i + 1 < (n & 7) + 1; ++i) p[i + 1] = p[i] + p[i + 1];
}
// recursion
EXPORT uint32_t recurse(uint32_t n, uint32_t acc) {
    if ((n & 15) == 0) return acc;
    return recurse((n & 15) - 1, acc * 3 + n) + 1;
}
EXPORT uint32_t mutual_odd(uint32_t n, uint32_t acc);
EXPORT uint32_t mutual_even(uint32_t n, uint32_t acc) {
    return n == 0 ? acc : mutual_odd((n & 31) - ((n & 31) != 0), acc ^ n) + 2;
}
EXPORT uint32_t mutual_odd(uint32_t n, uint32_t acc) {
    return n == 0 ? acc + 100 : mutual_even(n - 1, acc + n) * 2;
}
// unknown calls: the callee is a runtime value and may write through any pointer
typedef uint32_t (*callback)(uint32_t *, uint32_t);
EXPORT uint32_t unknown_call(callback fn, uint32_t *p, uint32_t v) {
    *p = v; uint32_t r = fn(p, v + 1); return r * 3 + *p;
}
// ordinary scalar idioms
EXPORT uint32_t bit_counts(uint32_t a, uint32_t b) {
    return (a ? (uint32_t)__builtin_clz(a) : 32u) * 1000u + (b ? (uint32_t)__builtin_ctz(b) : 32u) +
           (uint32_t)__builtin_popcount(a ^ b) * 100000u;
}
EXPORT uint64_t bit_counts_wide(uint64_t a, uint64_t b) {
    return (a ? (uint64_t)__builtin_clzll(a) : 64u) * 1000u + (b ? (uint64_t)__builtin_ctzll(b) : 64u) +
           (uint64_t)__builtin_popcountll(a & b) * 100000u;
}
EXPORT uint32_t rotates(uint32_t a, uint32_t b) {
    uint32_t n = b & 31;
    uint32_t r = (a << n) | (a >> ((32 - n) & 31));
    return ((r >> 7) | (r << 25)) ^ ((r + b) >> 13 | (r + b) << 19);
}
EXPORT uint64_t byte_order(uint64_t a, uint64_t b) {
    return __builtin_bswap64(a) + __builtin_bswap32((uint32_t)b) + __builtin_bswap16((uint16_t)(a ^ b));
}
EXPORT uint32_t byte_order_word(uint32_t a, uint32_t b) { return __builtin_bswap32(a) ^ __builtin_bswap16((uint16_t)b); }
#ifdef __SIZEOF_INT128__
EXPORT uint64_t wide_add(uint64_t a, uint64_t b) {
    unsigned __int128 v = ((unsigned __int128)a << 64 | b) + ((unsigned __int128)b << 64 | a);
    v -= ((unsigned __int128)(a ^ b) << 32);
    return (uint64_t)(v >> 64) ^ (uint64_t)v;
}
EXPORT uint64_t wide_shift(uint64_t a, uint64_t b) {
    unsigned __int128 v = (unsigned __int128)a << 64 | b;
    unsigned n = (unsigned)(a ^ b) & 127;
    return (uint64_t)(v >> n) ^ (uint64_t)((v << n) >> 64);
}
EXPORT uint32_t wide_compare(uint64_t a, uint64_t b) {
    __int128 x = (__int128)(int64_t)a * 3, y = (__int128)(int64_t)b;
    return (uint32_t)(x < y) | (uint32_t)(x == y) << 1;
}
#endif
// Products of two 32-bit numbers that are subtracted, or that change their sign.
EXPORT uint64_t long_products(uint64_t a, uint64_t b) {
    uint64_t rest = a - (uint64_t)(uint32_t)b * (uint32_t)(a >> 32);
    return rest ^ (0 - (uint64_t)(uint32_t)a * (uint32_t)(b >> 32));
}
EXPORT uint64_t long_signed_products(uint64_t a, uint64_t b) {
    uint64_t rest = a - (uint64_t)((int64_t)(int32_t)b * (int32_t)(a >> 32));
    return rest ^ (0 - (uint64_t)((int64_t)(int32_t)a * (int32_t)(b >> 32)));
}
EXPORT uint64_t divide_wide(uint64_t a, uint64_t b) {
    if (b == 0 || ((int64_t)b == -1)) return 5;
    return a / b + a % b * 3 + (uint64_t)((int64_t)a / (int64_t)b) + (uint64_t)((int64_t)a % (int64_t)b) * 5;
}
EXPORT uint32_t divide_word(uint32_t a, uint32_t b) { return b ? a / b + a % b * 7 + a / 10 + a % 10 : 9; }
EXPORT uint32_t divide_narrow(uint32_t a, uint32_t b) {
    int8_t x = (int8_t)a, y = (int8_t)(b | 1);
    uint16_t u = (uint16_t)a, v = (uint16_t)(b | 1);
    return (uint32_t)(int32_t)(x / y) + (uint32_t)(int32_t)(x % y) * 3u + (uint32_t)(u / v) * 11u + (uint32_t)(u % v);
}
EXPORT int64_t divide_constant(int64_t a, int64_t b) { return a / 1000 + a % 60 + b / -9 + (b >> 3) + a / 8; }
EXPORT int32_t clamp(int32_t a, int32_t b) {
    int32_t low = a < b ? a : b, high = a < b ? b : a;
    int32_t magnitude = low < 0 ? (int32_t)(0u - (uint32_t)low) : low;
    return high > 1000 ? 1000 : (magnitude > 200 ? 200 : magnitude);
}
EXPORT uint32_t saturate(uint32_t a, uint32_t b) {
    uint32_t sum, difference;
    if (__builtin_add_overflow(a, b, &sum)) sum = 0xffffffffu;
    if (__builtin_sub_overflow(a, b, &difference)) difference = 0;
    int32_t s;
    if (__builtin_add_overflow((int32_t)a, (int32_t)b, &s)) s = 17;
    int32_t m;
    if (__builtin_mul_overflow((int32_t)a, (int32_t)b, &m)) m = 23;
    return sum ^ difference ^ (uint32_t)s ^ (uint32_t)m;
}
struct packed_bits { uint32_t a : 3; int32_t b : 7; uint32_t c : 13; int32_t d : 9; };
EXPORT uint32_t bitfields(uint32_t a, uint32_t b) {
    struct packed_bits v = {a & 7, 0, b & 0x1fff, 0};
    v.b = (int32_t)(a << 20) >> 25;
    v.d = (int32_t)(b << 10) >> 23;
    return (uint32_t)(v.b + v.d) + v.a * v.c;
}
EXPORT uint32_t string_length(uint32_t a, uint32_t b) {
    volatile uint8_t text[9];
    for (uint32_t i = 0; i < 8; ++i) text[i] = (uint8_t)(i < (a & 7) ? 'a' + (b & 15) : 0);
    text[8] = 0;
    uint32_t n = 0;
    while (text[n]) ++n;
    return n;
}
EXPORT uint32_t local_array(uint32_t a, uint32_t b) {
    uint32_t v[8];
    for (uint32_t i = 0; i < 8; ++i) v[i] = a * i + b;
    for (uint32_t i = 7; i > 0; --i) v[i - 1] ^= v[i] >> 3;
    return v[a & 7] + v[0];
}
static const uint16_t table16[8] = {3, 1, 4, 1, 5, 9, 2, 6};
EXPORT uint32_t constant_table(uint32_t a, uint32_t b) { return table16[a & 7] * 100u + table16[b & 7]; }
EXPORT uint32_t collatz_max(uint32_t a, uint32_t b) {
    uint32_t top = 0;
    a &= 0xffff;
    for (uint32_t i = 0; i < (b & 63); ++i) {
        if (a > top) top = a;
        if (a <= 1) break;
        if (a & 1) { a = 3 * a + 1; continue; }
        a >>= 1;
    }
    return top;
}
EXPORT uint32_t narrow_mix(uint32_t a, uint32_t b) {
    uint8_t x = (uint8_t)(a + b);
    int16_t y = (int16_t)(a * b);
    uint8_t z = (uint8_t)(x << 3 | x >> 5);
    return (uint32_t)(int32_t)y + z + (uint8_t)(x - 200) + ((int8_t)x < (int8_t)z);
}
EXPORT uint32_t conditional_chain(uint32_t a, uint32_t b) {
    if (a > 5 && b < 9 && (a ^ b) != 3) return 1;
    if ((a == 7 || b == 100) && a != b) return 2;
    return a == 0 ? 3 : (b == 0 ? 4 : (a > b) + 5);
}
EXPORT uint32_t bit_mask_switch(uint32_t a, uint32_t b) {
    switch (a & 63) {
        case 1: case 4: case 9: case 16: case 25: case 36: case 49: return b + 1;
        case 2: case 8: case 32: return b ^ 5;
        default: return b | (a >> 1 & 1);
    }
}
EXPORT uint64_t bit_set(uint64_t a, uint64_t b) {
    unsigned n = (unsigned)b & 63;
    uint64_t v = a | (uint64_t)1 << n;
    v ^= (uint64_t)1 << ((n + 7) & 63);
    v &= ~((uint64_t)1 << ((n + 13) & 63));
    return (a >> n & 1) ? v : v + 1;
}
EXPORT uint32_t halve_until(uint32_t a, uint32_t b) {
    uint32_t odd = 0;
    while (a) { odd += a & 1 ? b : 1; a >>= 1; }
    return odd;
}
EXPORT uint64_t wide_multiply(uint64_t a, uint64_t b) {
    int64_t s;
    uint64_t u;
    uint64_t r = 0;
    if (__builtin_mul_overflow((int64_t)a, (int64_t)b, &s)) r |= 1;
    if (__builtin_mul_overflow(a, b, &u)) r |= 2;
    return r ^ (uint64_t)s ^ u >> 7;
}
// every join value takes the old value of the next one, so edge copies must act at once
EXPORT uint64_t rotate_phi(uint64_t a, uint64_t b) {
    uint64_t c = a ^ 0x55;
    for (uint64_t n = (a + b) & 15; n; --n) { uint64_t t = a; a = b; b = c; c = t; }
    return a * 3 + b * 5 + c;
}
// the loop starts at the first instruction, so the entry is also a join
EXPORT uint64_t entry_loop(uint64_t a, uint64_t b) {
    do { b ^= a; a >>= 3; } while (a);
    return b;
}
// the body reaches below its entry address
#if defined(__ELF__) && defined(__aarch64__)
__asm__(".text\n.p2align 2\n0: sub x1, x1, #1\nadd x0, x0, x1\n.globl below_entry\n.type below_entry, %function\nbelow_entry:\n"
        "and x1, x1, #15\ncbnz x1, 0b\nret\n.size below_entry, .-below_entry\n");
#elif defined(__ELF__) && defined(__x86_64__)
__asm__(".text\n0: subq $1, %rsi\naddq %rsi, %rdi\n.globl below_entry\n.type below_entry, @function\nbelow_entry:\n"
        "andq $15, %rsi\njne 0b\nmovq %rdi, %rax\nret\n.size below_entry, .-below_entry\n");
#else
EXPORT uint64_t below_entry(uint64_t a, uint64_t b) {
    while (b &= 15) a += --b;
    return a;
}
#endif
// a call that does not return, followed by code that is not a continuation of it
static __attribute__((noinline, noreturn)) void stop_here(uint32_t code) {
    static volatile uint32_t last;
    for (;;) last = code;
}
EXPORT uint32_t guarded_sum(uint32_t a, uint32_t b) {
    uint32_t r = a * 3 + b;
    if ((a ^ b) == 0xdeadbeefu) stop_here(r);
    if (a == 0x5eed5eedu) stop_here(b);
    return r ^ a >> 3;
}
EXPORT __attribute__((noinline)) uint32_t tail_target(uint32_t a, uint32_t b) { return a * 7 ^ b; }
EXPORT __attribute__((noinline)) uint32_t tail_other(uint32_t a, uint32_t b) { return a - b * 5; }
// a leaf that ends in two transfers, one of them often conditional
EXPORT uint32_t tail_leaf(uint32_t a, uint32_t b) {
    if (a < b) return tail_other(a, b);
    return tail_target(b, a);
}
// the frame is torn down before the transfer
EXPORT uint32_t tail_framed(uint32_t a, uint32_t b) {
    uint32_t c = tail_other(a, b);
    c ^= tail_target(c, a);
    return tail_target(c + b, a);
}
// The result of the last call is the result. On x86-64 no instruction here names its register.
EXPORT __attribute__((noinline)) void change_word(uint32_t *p, uint32_t by) { *p ^= by * 9; }
EXPORT int32_t passed_on(uint32_t a, uint32_t b) {
    uint32_t words[6];
    words[2] = a;
    change_word(&words[2], b);
    return (int32_t)tail_target(words[2], b);
}
// an argument that only some paths change, so its register still holds the parameter on the others
EXPORT uint32_t joined_argument(uint32_t a, uint32_t b) {
    if (b & 1) a = b * 3;
    else if (b & 2) a ^= b;
    return tail_target(a, b) + 1;
}
// One expression of more operations than the text writes inside each other, so it is cut. Each step reads the one before it
// once, the first two kinds as a signed number.
#define FOUR(step, x) step(step(step(step(x))))
#define SIXTEEN(step, x) FOUR(step, FOUR(step, FOUR(step, FOUR(step, x))))
#define HALF(x) ((uint64_t)((int64_t)(x) >> 1) + b)
#define NARROW(x) ((uint64_t)(int64_t)((int32_t)(x) >> 1) + b)
#define PART(x) ((x) / b + a)
EXPORT uint64_t long_halves(uint64_t a, uint64_t b) { return SIXTEEN(HALF, SIXTEEN(HALF, SIXTEEN(HALF, a))); }
EXPORT uint64_t long_narrows(uint64_t a, uint64_t b) { return SIXTEEN(NARROW, SIXTEEN(NARROW, SIXTEEN(NARROW, a))); }
EXPORT uint64_t long_parts(uint64_t a, uint64_t b) { b |= 1; return SIXTEEN(PART, SIXTEEN(PART, SIXTEEN(PART, a))); }
// The bytes the test writes over another function compute this.
EXPORT uint32_t patched_xor(uint32_t a, uint32_t b) { return a ^ b; }
