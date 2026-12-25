// Calls whose callee takes its arguments off the stack, next to calls whose caller does it (BLK-10). The name of an
// import says how many bytes it takes; `keep` and `through_kept` take none. removed_arguments_test.py builds this for
// 32-bit Windows, and with HOST for the computer that runs the test. There it gives the expected results.
typedef unsigned u32;
typedef unsigned long long u64;
#ifdef __ELF__
// On Linux only the address of a returned structure goes with the callee.
struct three { u32 a, b, c; };
struct three make(u32 a, u32 b);
u32 keep(u32 a);
__attribute__((noinline)) struct three own(u32 a, u32 b) { struct three result = {a + 1, b * 3, a ^ b}; return result; }
u32 uses_make(u32 a, u32 b) { struct three got = make(a, b); return keep(got.a) + got.b * 3 + got.c + b; }
u32 uses_own(u32 a, u32 b) { struct three got = own(a, b); return keep(got.a) + got.b * 3 + got.c + b; }
u32 uses_both(u32 a, u32 b) { struct three x = own(a, b), y = make(b, x.a); return keep(x.b) + y.b * 3 + x.c + keep(y.c); }
#else
#ifdef HOST
#define IMPORT static
#define STD
#define FAST
#define EXPORT __attribute__((noinline))
#else
#define IMPORT __declspec(dllimport)
#define STD __stdcall
#define FAST __fastcall
#define EXPORT __declspec(dllexport) __attribute__((noinline))
#endif

IMPORT u32 STD take0(void);
IMPORT u32 STD take12(u32 a, u32 b, u32 c);
IMPORT u32 STD odd8(u32 a, u32 b);
IMPORT u32 FAST fast12(u32 a, u32 b, u32 c);
IMPORT u32 STD take4(u32 a);
IMPORT u32 STD take8(u32 a, u32 b);
IMPORT u32 STD take20(u32 a, u32 b, u32 c, u32 d, u32 e);
IMPORT u32 STD read8(char *to, u32 size);
IMPORT u32 STD wide16(u64 a, u64 b);
IMPORT u32 keep1(u32 a);
IMPORT u32 keep2(u32 a, u32 b);
IMPORT u32 keepv(const char *format, ...);

EXPORT u32 one(u32 a, u32 b) { return take8(a, 5) + b; }
EXPORT u32 one_kept(u32 a, u32 b) { return keep2(a, 5) + b; }
EXPORT u32 two(u32 a, u32 b) { u32 x = take8(a, b); return take4(x + b) * a + b; }
EXPORT u32 mixed(u32 a, u32 b) { u32 x = keep2(a, b); u32 y = take8(x, a); return keep1(y) + take4(x) + a * b; }
EXPORT u32 nested(u32 a, u32 b) { u32 x = take8(a, b), y = keep2(b, x); return take8(take4(a), y) ^ b; }
EXPORT u32 looped(u32 a, u32 b) {
    u32 sum = b;
    for (u32 i = 0; i < (a & 15); ++i) { sum += take8(i, sum); sum ^= keep1(sum); }
    return sum;
}
EXPORT u32 sometimes(u32 a, u32 b) {
    u32 x = b;
    if (a & 1) x = take8(a, b);
    if (a & 2) x += keep2(a, x);
    if (a & 4) x ^= take20(a, b, x, 1, 2);
    return x + a;
}
EXPORT u32 with_local(u32 a, u32 b) { char text[24]; u32 n = read8(text, sizeof text); return text[a & 15] + n + text[b & 7]; }
EXPORT u32 many(u32 a, u32 b) { u32 x = take20(a, b, 3, 4, 5); x = x * 3 + take20(b, a, 5, 4, 3); x = x * 3 + take0(); return x * 3 + keepv("%u", a) + b; }
EXPORT u32 wide(u32 a, u32 b) { return wide16(((u64)a << 32) | b, b) + a; }
EXPORT u32 last(u32 a, u32 b) { return take8(b, a); }
EXPORT u32 last_kept(u32 a, u32 b) { return keep2(b, a); }
EXPORT u32 STD own(u32 a, u32 b) { u32 x = take8(b, a); return take4(a) + x * 3 + b; }
EXPORT u32 calls_own(u32 a, u32 b) { u32 x = own(a, b); return own(b, a) + x * 3 + a; }
EXPORT u32 STD ignores(u32 a, u32 b, u32 c) { return b * 3 + 1; }
EXPORT u32 calls_ignores(u32 a, u32 b) { return ignores(a, b, 7) + a; }
EXPORT u32 no_use(u32 a, u32 b) { take8(a, b); take4(a); keep1(b); return 3; }
// The stack pointer comes back from ebp, and nobody else calls the import. So only its name can tell the number.
EXPORT u32 unproven(u32 a, u32 b) { volatile unsigned char *room = __builtin_alloca((a & 60) + 4); room[0] = 5; return take12(a, b, room[0]) + b; }
EXPORT u32 unproven_fast(u32 a, u32 b) { volatile unsigned char *room = __builtin_alloca((a & 60) + 4); room[0] = 5; return fast12(a, b, room[0]) + b; }
// One of these two is wrong about its callee, so nobody believes either of them.
EXPORT u32 odd_two(u32 a, u32 b) { return odd8(a, b) + b; }
#ifdef HOST
EXPORT u32 odd_one(u32 a, u32 b) { return 0; }
#else
extern u32 (STD *const slot_of_odd8)(u32) __asm__("__imp__odd8@8");
EXPORT u32 odd_one(u32 a, u32 b) { return slot_of_odd8(a) + b; }
#endif
EXPORT u32 odd_unproven(u32 a, u32 b) { volatile unsigned char *room = __builtin_alloca((a & 60) + 4); room[0] = 5; return odd8(a, room[0]) + b; }
// Nobody knows where these go, so only the stack around the call says something.
EXPORT u32 through(u32 (STD *f)(u32, u32), u32 a) { return f(a, 7) + a; }
EXPORT u32 through_kept(u32 (*f)(u32, u32), u32 a) { return f(a, 7) + a; }
EXPORT u32 through_two(u32 (STD *f)(u32, u32), u32 (*g)(u32), u32 a) { u32 x = f(a, 7); return g(x) + a * x; }
struct Object { struct Table { u32 (STD *add)(struct Object *, u32); u32 (STD *drop)(struct Object *); } *table; u32 value; };
EXPORT u32 method(struct Object *o, u32 a) { u32 x = o->table->add(o, a); o->table->drop(o); return x + a; }

#ifdef HOST
IMPORT u32 take0(void) { return 17; }
IMPORT u32 take12(u32 a, u32 b, u32 c) { return a * 3 + b * 5 + c * 7; }
IMPORT u32 odd8(u32 a, u32 b) { return a + b * 2; }
IMPORT u32 fast12(u32 a, u32 b, u32 c) { return a * 7 + b * 5 + c * 3; }
IMPORT u32 take4(u32 a) { return a * 3 + 1; }
IMPORT u32 take8(u32 a, u32 b) { return a * 5 ^ b; }
IMPORT u32 take20(u32 a, u32 b, u32 c, u32 d, u32 e) { return a + b * 3 + c * 5 + d * 7 + e * 11; }
IMPORT u32 read8(char *to, u32 size) { for (u32 n = 0; n < size; ++n) to[n] = (char)(n * 37 + size); return size - 1; }
IMPORT u32 wide16(u64 a, u64 b) { return (u32)(a >> 32) * 3 + (u32)a + (u32)(b >> 32) * 5 + ((u32)b ^ 9); }
IMPORT u32 keep1(u32 a) { return a ^ 0x55; }
IMPORT u32 keep2(u32 a, u32 b) { return a * 7 - b; }
IMPORT u32 keepv(const char *format, ...) {
    __builtin_va_list list;
    __builtin_va_start(list, format);
    const u32 first = __builtin_va_arg(list, u32);
    __builtin_va_end(list);
    return first * 9;
}
static u32 added(struct Object *o, u32 a) { return o->value += a; }
static u32 dropped(struct Object *o) { return o->value = 0; }
#endif
#endif
