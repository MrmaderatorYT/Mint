/* Calls whose callee nobody declared (ABI-03). The callers return what the callees make of their
   arguments, so a lost, moved or invented argument changes the result. Every callee uses all of
   its parameters. */
typedef unsigned u32;
typedef unsigned long long u64;
#ifndef EXPORT
#define EXPORT __attribute__((noinline))
#endif
#ifndef CALLEE
#define CALLEE __attribute__((noinline))
#endif

#define ALWAYS static inline __attribute__((always_inline))
ALWAYS u64 bits(double v) { union { double d; u64 u; } x; x.d = v; return x.u; }
ALWAYS u32 bits32(float v) { union { float f; u32 u; } x; x.f = v; return x.u; }

CALLEE u32 take1(u32 a) { return a * 31 + 5; }
CALLEE u32 take2(u32 a, u32 b) { return a * 7 + (b ^ 0x51); }
CALLEE u32 take3(u32 a, u32 b, u32 c) { return a * 131 + b * 17 + (c ^ 0x2a); }
CALLEE u64 wide2(u64 a, u64 b) { return a * 3 + (b >> 7); }
CALLEE u64 wide_mixed(u32 a, u64 b, u32 c) { return b * c + a; }
/* 32-bit ARM has no even register left for the last one and passes all of it on the stack. */
CALLEE u64 wide_last(u32 a, u32 b, u32 c, u64 d) { return d * 3 + a * 5 + b * 7 + c; }
CALLEE u64 many(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i, u64 j) {
    return a + b * 2 + c * 3 + d * 5 + e * 7 + f * 11 + g * 13 + h * 17 + i * 19 + (j ^ 0x55) * 23;
}
CALLEE u64 real1(double a) { return bits(a) ^ 0x1234; }
CALLEE u64 real2(double a, double b) { return bits(a) * 3 + bits(b); }
CALLEE u64 real_mixed(u32 a, double b, u32 c, double d, u32 e) { return bits(b) * a + bits(d) * c + e; }
CALLEE u32 single2(float a, u32 b, float c) { return bits32(a) * 5 + b * 3 + bits32(c); }
CALLEE double halved(double a) { return a * 0.5; }
/* What only passes its parameters on says nothing about them itself. */
CALLEE u32 relay(u32 a, u32 b, u32 c) { return take3(a, b, c) + 1; }
CALLEE u32 relay_twice(u32 a, u32 b, u32 c) { return relay(a, b, c) + 1; }
CALLEE u64 relay_real(double a, double b) { return real2(a, b) + 1; }
/* These end with a jump. The next function finds the arguments behind the registers where the caller of this one has put them. */
CALLEE u32 jump3(u32 a, u32 b, u32 c) { return take3(a, b, c); }
CALLEE u64 jump_many(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i, u64 j) { return many(a, b, c, d, e, f, g, h, i, j); }
/* The rest of the code follows a call that does not return. */
CALLEE __attribute__((noreturn)) void stop(u32 a) { for (;;) *(volatile u32 *)4096 = a; }
CALLEE u32 checked(u32 a, u32 b) {
    if (a == 0x7654321) stop(b);
    return a * 9 + b * 0x12345677;
}
CALLEE u64 collect(const char *kinds, ...) {
    __builtin_va_list list;
    u64 sum = 1;
    __builtin_va_start(list, kinds);
    for (; *kinds; ++kinds) {
        if (*kinds == 'w') sum = sum * 33 + __builtin_va_arg(list, u32);
        if (*kinds == 'u') sum = sum * 33 + __builtin_va_arg(list, u64);
        if (*kinds == 'd') sum = sum * 33 + bits(__builtin_va_arg(list, double));
    }
    __builtin_va_end(list);
    return sum;
}
/* It ends with a jump to a function that saves every register an unnamed argument can be in, and none of that is its own.
   The second parameter already is where it has to be. */
CALLEE u64 handed_over(u32 a, u32 b) { return collect("ww;;", b, a ^ 5); }
/* For a zero source an x86 bit scan leaves its register alone, which reads nothing of the caller. */
CALLEE u32 scanned(u32 a, u32 b) { return (31 - (u32)__builtin_clz(a | 1)) * 3 + (u32)__builtin_ctz(b | 256) * 5 + (a ^ b); }
/* Values that are stored next to each other share a vector register on the way. */
CALLEE void store_pair(double *out, double a, double b) { out[0] = a; out[1] = b; }
CALLEE void store_singles(float *out, float a, float b, float c, float d) { out[0] = a; out[1] = b; out[2] = c; out[3] = d; }
/* The parameter is left where the result goes, on one way or always. Whoever reads the result shows that it was one.
   Hidden, so that the code finds `chosen` without a table that only a loader fills. */
__attribute__((visibility("hidden"))) u32 chosen = 1;
CALLEE u32 kept(u32 a) { return chosen ? a : 7; }
CALLEE u64 kept_wide(u64 a) { return chosen ? a : 7; }
CALLEE unsigned char low_byte(u32 a) { return (unsigned char)a; }
CALLEE double kept_real(double a) { return chosen ? a : 7.5; }
CALLEE u32 relay_kept(u32 a) { return kept(a) + 1; }
CALLEE void fill(u32 a, u32 *out) { *out = a * 3 + 1; }
/* Several calls can get the same value, one on each way or one behind the other. So none of them shows alone that the
   parameters it comes from are read (BLK-97). */
CALLEE u32 sum_ways(u32 a, u32 b) { u32 c = a + b; return chosen & 4 ? take1(c) : kept(c); }
CALLEE u32 swap_ways(u32 a, u32 b) { if (chosen & 4) return take2(b, a); return checked(b, a); }
CALLEE u32 narrow_ways(u32 a, u32 b) { u32 c = (u32)(short)a, d = (unsigned char)b; if (chosen & 4) return take2(c, d); return checked(c, d); }
CALLEE u32 some_ways(u32 a, u32 b) { u32 c = a + b; if (chosen & 4) return 5; return chosen & 1 ? take1(c) : take2(c, 6); }
CALLEE u64 wide_ways(u64 a, u64 b) { u64 c = a + b; return chosen & 4 ? wide2(c, 8) : wide2(c, 9); }
CALLEE u64 real_ways(double a, double b) { double c = a * b; return chosen & 4 ? real1(c) : real2(c, 0.5); }
/* Nobody reads what these instructions return (BLK-98). The atomic instructions of 32-bit ARM have no model. */
#if defined(__aarch64__)
#define ATOMIC CALLEE __attribute__((target("lse")))
#else
#define ATOMIC CALLEE
#endif
#if defined(__arm__)
#define ADD(at, value) (*(at) += (value))
#define PUT(at, value) (*(at) = (value))
#define OR(at, value) (*(at) |= (value))
#else
#define ADD(at, value) __atomic_fetch_add(at, value, __ATOMIC_SEQ_CST)
#define PUT(at, value) __atomic_exchange_n(at, value, __ATOMIC_SEQ_CST)
#define OR(at, value) __atomic_fetch_or(at, value, __ATOMIC_SEQ_CST)
#endif
ATOMIC void add_one(u32 *at) { ADD(at, 1); }
ATOMIC void add_value(u32 *at, u32 value) { ADD(at, value); }
ATOMIC void put_value(u32 a, u32 *at, u32 value) { PUT(at, value ^ a); }
ATOMIC void set_bits(u32 *at, u32 value) { OR(at, value); }
#if defined(__arm__)
/* A push that keeps a parameter for later, one that only makes room for the word of a callee, one that a pop into another
   register takes back, one that makes room for the word of an unknown callee, and one whose place another store takes. */
__attribute__((naked)) CALLEE u32 pushed(u32 a, u32 b, u32 c) {
    __asm__("push {r4, lr}\n str r2, [sp, #-8]!\n mov r4, r1\n bl take1\n eor r0, r0, r4\n ldr r1, [sp]\n bl take2\n add sp, sp, #8\n pop {r4, pc}");
}
__attribute__((naked)) CALLEE u32 room(u32 a) { __asm__("push {r1, lr}\n mov r1, sp\n bl fill\n ldr r0, [sp]\n add sp, sp, #4\n pop {pc}"); }
__attribute__((naked)) CALLEE u32 popped(u32 a) { __asm__("push {r2, lr}\n bl take1\n add r0, r0, #1\n pop {r1, pc}"); }
__attribute__((naked)) CALLEE u32 called(u32 a, u32 b) { __asm__("push {r2, lr}\n mov r3, r1\n mov r1, sp\n blx r3\n ldr r0, [sp]\n add sp, sp, #4\n pop {pc}"); }
__attribute__((naked)) CALLEE u32 spilled(u32 a) { __asm__("push {r3, lr}\n str r0, [sp]\n bl take1\n ldr r1, [sp]\n eor r0, r0, r1\n add sp, sp, #4\n pop {pc}"); }
#else
CALLEE u32 pushed(u32 a, u32 b, u32 c) { return take2(take1(a) ^ b, c); }
CALLEE u32 room(u32 a) { u32 out; fill(a, &out); return out; }
CALLEE u32 popped(u32 a) { return take1(a) + 1; }
CALLEE u32 called(u32 a, u32 b) { u32 out; fill(a ^ b, &out); return out; }
CALLEE u32 spilled(u32 a) { return take1(a) ^ a; }
#endif
/* The compiler chooses the convention of a function that only this file calls. */
static __attribute__((noinline)) u32 local3(u32 a, u32 b, u32 c) { return a * 29 + b * 3 + (c ^ 0x33); }
static __attribute__((noinline)) u32 local4(u32 a, u32 b, u32 c, u32 d) { return a * 29 + b * 3 + (c ^ 0x33) - d; }

EXPORT u32 passed_on(u32 a, u32 b) { return take3(a, b, 7) + 1; }
EXPORT u32 passed_swapped(u32 a, u32 b) { return take3(b, 9, a) ^ a; }
EXPORT u32 joined(u32 a, u32 b) { u32 x = a > b ? b : 3; return take3(a, x, 5) + x; }
EXPORT u32 joined_calls(u32 a, u32 b) { u32 x; if (a & 1) x = take1(b); else x = b * 3; return take2(a, x) + 1; }
EXPORT u32 loaded_again(u32 a, u32 b) {
    u32 x;
    if (a > 10) x = take1(a) * (b | 1); else if (a == 3) x = 0; else x = take2(a, 1);
    return take2(b, x) + 2;
}
EXPORT u32 through(u32 a, u32 b) { return relay_twice(a, b, 6) + 3; }
EXPORT u32 jumped(u32 a, u32 b) { return jump3(b, 51, a) + 3; }
EXPORT u64 jumped_far(u64 a, u64 b) { return jump_many(61, a, 62, b, 63, 64, 65, 66, a ^ b, 67) + 3; }
EXPORT u32 result_passed(u32 a, u32 b) { return take2(take1(a), take1(b)); }
EXPORT u32 in_loop(u32 a, u32 b) { u32 s = 1; for (u32 i = 0; i < (b & 7); ++i) s = take3(s, i, a); return s; }
EXPORT u32 behind_check(u32 a, u32 b) { return checked(b, a) + checked(a, 11); }
EXPORT u32 to_local(u32 a, u32 b) { return local3(a, b, 13) + local3(b, 14, a) + local4(b, a, 15, b ^ a) + local4(16, a, b, 17); }
EXPORT u64 passed_wide(u64 a, u64 b) { return wide2(b, a) + wide_mixed((u32)a, b, 4) + wide_last((u32)b, 8, (u32)a, b); }
EXPORT u64 on_the_stack(u64 a, u64 b) { return many(a, b, 21, 22, 23, 24, 25, 26, a ^ b, b + 3); }
/* Nothing reads these parameters but what computes an argument on the stack. */
EXPORT u64 computed_for_stack(u64 a, u64 b) { return many(31, 32, 33, 34, 35, 36, 37, 38, a + 1, b * 3) + 1; }
EXPORT u64 chosen_for_stack(u64 a, u64 b) { return many(31, 32, 33, 34, 35, 36, 37, 38, 39, a > b ? a : b) + 1; }
/* These say something to the processor and leave every register alone. */
#if defined(__aarch64__)
#define HINTS() __asm__ volatile("yield; hint #7; csdb")
#elif defined(__x86_64__) || defined(__i386__)
#define HINTS() __asm__ volatile("pause")
#elif defined(__arm__)
#define HINTS() __asm__ volatile("yield; sev")
#else
#define HINTS() __asm__ volatile("")
#endif
EXPORT u32 behind_hints(u32 a, u32 b) { HINTS(); return take3(a, b, 19); }
/* The last argument is read in front of the call too, so its register proves nothing. */
EXPORT u64 also_read(u64 a, u64 b) { u64 x = b ^ 21; if (x < 4) return a; return collect("%llu:%llu", a, x) + collect("one %w", 22u); }
EXPORT u64 not_counted(u64 a, u64 b) { return collect("wuwu", (u32)a, b, 18u, b ^ 20) + collect("uuudd", a, b, a ^ 19, 2.5, 0.25); }
EXPORT u32 unnamed_behind(u32 a, u32 b) { return (u32)handed_over(a, b) ^ (u32)handed_over(27, a); }
EXPORT u64 real_passed(double a, double b) { return real2(a, b) + 1; }
EXPORT u64 real_swapped(double a, double b) { return real2(b, a) ^ real1(b); }
EXPORT u64 real_joined(double a, double b) { double x = a < b ? a : 2.5; return real2(x, b) + 1; }
EXPORT u64 real_between(double a, double b) { return real_mixed(31, a, 32, b, 33) + relay_real(b, 0.75); }
EXPORT u64 real_result(double a, double b) { return real2(halved(b), a); }
EXPORT u32 real_single(float a, float b) { return single2(b, 34, a) + 1; }
EXPORT u32 scans(u32 a, u32 b) { return scanned(a, b) + scanned(b, 48); }
EXPORT u64 real_stored(double a, double b) { double v[2]; store_pair(v, b, a); return bits(v[0]) * 3 + bits(v[1]); }
EXPORT u32 singles_stored(float a, float b) { float v[4]; store_singles(v, b, a, 1.5f, a); return bits32(v[0]) * 3 + bits32(v[1]) * 5 + bits32(v[2]) * 7 + bits32(v[3]); }
/* On ARM both numbers lie in one register. They change places in a loop, are the halves of another one, and are taken out of two. */
EXPORT u32 singles_moved(float a, float b) { for (u32 i = bits32(a) & 3; i != 0; --i) { float t = a; a = b * 0.5f; b = t; } return single2(a, 5, b) + 1; }
EXPORT u64 halves_joined(float a, float b) { union { float f[2]; double d; } x; x.f[0] = b; x.f[1] = a; return real1(x.d) + 1; }
EXPORT u32 halves_taken(double a, double b) { union { double d; float f[2]; } x, y; x.d = a * 2.0; y.d = b; return single2(x.f[1], 6, y.f[0]) + bits32(y.f[0]) * 3 + bits32(y.f[1]); }
EXPORT u32 result_kept(u32 a, u32 b) { return kept(b) * 3 + low_byte(a) * 5 + relay_kept(b ^ 1); }
EXPORT u64 wide_kept(u64 a, u64 b) { return kept_wide(a) * 3 + (b ^ 23); }
EXPORT u64 real_kept(double a, double b) { return bits(kept_real(a)) * 3 + bits(b); }
EXPORT u32 on_all_ways(u32 a, u32 b) { return sum_ways(a, 41) + swap_ways(b, a) * 3 + narrow_ways(42, b) * 5 + some_ways(b, 43) * 7; }
EXPORT u64 wide_on_ways(u64 a, u64 b) { return wide_ways(b, 44) + wide_ways(a, b) * 3; }
EXPORT u64 real_on_ways(double a, double b) { return real_ways(b, a) + 1; }
EXPORT u32 atomically(u32 a, u32 b) {
    u32 cells[4] = {a, b, 7, a ^ b};
    add_one(cells); add_value(cells + 1, a); put_value(b, cells + 2, a); set_bits(cells + 3, 45);
    return cells[0] + cells[1] * 3 + cells[2] * 5 + cells[3] * 7;
}
EXPORT u32 waits(u32 a, u32 b) { return pushed(a, b, 28) + room(b) * 3 + popped(a ^ b) * 5 + called(b, a) + spilled(b) * 7; }
EXPORT u32 unknown_target(u32 (*fn)(u32 *, u32), u32 *p, u32 v) { return fn(p, v) + *p; }
/* Nobody knows what these call either. Here an argument stays where it was, or something else needs it as well. */
typedef u32 (*fn1)(u32);
typedef u32 (*fn2)(u32, u32);
typedef u32 (*fn3)(u32, u32, u32);
typedef struct object { u32 (**table)(struct object *, u32); } object;
extern u32 outside(u32, u32, u32);
extern u32 outside4(u32, u32, u32, u32);
EXPORT u32 goes_on(u32 a, u32 b, u32 c, fn3 *f) { return (*f)(a + 1, b + 1, c) + 1; }
EXPORT u32 goes_outside(u32 a, u32 b, u32 c) { return outside(a + 1, b + 1, c) + c; }
EXPORT u32 straight(u32 a, u32 b, u32 c) { return outside(a, b, c) + 1; }
EXPORT u32 filled(u32 a) { return outside4(a + 1, a, 2, 3) + 1; }
EXPORT u32 beside_single(const float *v, float *out, u32 a) { *out = v[0] * v[1]; return straight(a, 1, 2) + 1; }
EXPORT u32 read_again(u32 a, u32 *p, fn2 *f) { u32 v = p[1]; return (*f)(a + 1, v) + v; }
EXPORT u32 of_object(object *o, u32 n) { return o->table[2](o, n) + 1; }
/* The same as the last thing of a function. The compiler makes a jump of the call (BLK-99). */
EXPORT u32 ends_going_on(u32 a, u32 b, u32 c, fn3 *f) { return (*f)(a + 1, b + 1, c); }
EXPORT u32 ends_with_object(object *o, u32 n) { return o->table[2](o, n + 5); }
EXPORT u32 ends_with_pointer(fn2 f, u32 a, u32 b) { return f(b, a ^ 3); }
EXPORT u32 ends_with_one_of(u32 a, u32 b, fn2 f, fn2 g) { return (a > 7 ? f : g)(b + 2, 46); }
EXPORT u32 ends_with_result(u32 a, fn2 (*find)(u32)) { return find(a ^ 47)(48, 49); }
/* One instruction loads the function and its first argument. */
typedef struct closure { u32 (*code)(void *, u32); void *state; } closure;
EXPORT u32 starts(const closure *c, u32 n) { return c->code(c->state, n + 1) + 1; }
EXPORT u32 result_goes_on(u32 a, fn1 *f, fn1 *g) { return (*g)((*f)(a ^ 5)) + 1; }
EXPORT double real_goes_on(u32 a, double x, double (**f)(u32, double)) { return (*f)(a + 1, x) + 1.0; }
#if defined(__arm__)
/* On ARM r1 can be an argument even when it is untouched, read elsewhere, or holds the callee (BLK-100). */
typedef u32 (*four)(u32, u32, u32, u32);
EXPORT u32 untouched(four f, u32 a) { return f(5, a, 1000, 2000) + 1; }
EXPORT u32 ends_untouched(four f, u32 a) { return f(5, a, 1000, 2000); }
EXPORT u32 shared_word(four f, u32 a) { u32 v = a + 1; return f(v * 5, v, 1000, 2000) + 1; }
EXPORT u32 imported_words(u32 x, u32 a) { return outside4(5, a, 1000, 2000) + 1; }
EXPORT u32 written_word(four f, u32 a) { return f(5, a + 10, 1000, 2000) + 1; }
/* Clang at -O2 emits identical instructions for these, including blx r1. */
typedef u32 (*with_target)(u32, void (*)(void), u32, u32);
EXPORT u32 target_is_word(with_target f) { return f(5, (void (*)(void))f, 1000, 2000) + 1; }
EXPORT u32 wide_pair(u32 (*f)(u32, u64)) { return f(5, 0x7d0000003e8ULL) + 1; }
#endif
