// Functions that end with a jump to another one (BLK-14, BLK-29). leaving_jumps_test.py takes the symbols and the unwind
// data away, so only the code shows where each function is over. Only the exported ones keep their names.
typedef unsigned u32;
#ifdef _WIN32
#define API __declspec(dllexport) __attribute__((noinline))
#else
#define API __attribute__((noinline, visibility("default")))
#endif
#define LOCAL __attribute__((noinline))
// The compiler has to jump, also without optimization.
#define JUMP __attribute__((musttail)) return

volatile u32 seen;

LOCAL u32 mixed(u32 a, u32 b) { seen = a; return a * 31 + (b ^ seen); }
LOCAL u32 other(u32 a, u32 b) { seen = b; return a * 17 - (b & seen); }
// Something calls both of them.
API u32 calls_both(u32 a, u32 b) { return mixed(a, b) + other(b, 7) * 3; }

API u32 leaf(u32 a) { return mixed(a + 1, 3); }
API u32 framed(u32 a, u32 b) {
    u32 x = mixed(a, b);
    x ^= other(b, x);
    return mixed(x, a);
}
API u32 one_of(u32 a, u32 b) {
    if (a > b) JUMP mixed(a, b);
    JUMP other(b, a);
}
API u32 some_ways(u32 a, u32 b) {
    if (a == 0) return b;
    if (b == 9) return other(a, 5);
    seen = mixed(a, 1);
    if (seen & 4) return a + b;
    return mixed(b, seen);
}
API u32 by_number(u32 a, u32 b) {
    switch (a) {
        case 0: return mixed(b, 1);
        case 1: return other(b, 2);
        case 2: seen = b; return 5;
        case 3: return mixed(b, 11);
        case 4: return other(mixed(b, 4), 4);
        default: return b;
    }
}

// Nobody else calls it, and the way to it leads through a jump.
LOCAL u32 counted(u32 n) { return n < 2 ? 1 : counted(n - 1) * 3 + counted(n - 2) + n; }
API u32 starts(u32 n) { JUMP counted(n + 1); }

// Only a table names these two.
LOCAL u32 squared(u32 a) { seen = 2; return a * a; }
LOCAL u32 halved(u32 a) { seen = 1; return (a >> 1) + 1; }
static u32 (*const table[])(u32) = {squared, halved};
API u32 any(u32 which, u32 a) { return table[which & 1](a) + 1; }
API u32 one(u32 a) { JUMP halved(a ^ 5); }

// One call makes it a function, and a patch takes that away.
LOCAL u32 late(u32 a) { seen = a * 3; return seen + 9; }
API u32 calls_late(u32 a) { return late(a) + 1; }
API u32 jumps_late(u32 a) { JUMP late(a ^ 9); }

// Nobody calls the second and the third one. That they are functions is only in the source.
LOCAL u32 third(u32 a) { seen = 3; return a ^ seen; }
LOCAL u32 second(u32 a) { seen = 2; JUMP third(a + seen); }
API u32 first(u32 a) { seen = 1; JUMP second(a * 3); }

// The callee saves every register that an unnamed argument can be in.
LOCAL u32 sum_of(u32 count, ...) {
    __builtin_va_list list;
    u32 sum = 0;
    __builtin_va_start(list, count);
    while (count--) sum += __builtin_va_arg(list, u32);
    __builtin_va_end(list);
    return sum;
}
API u32 two(u32 a, u32 b) { return sum_of(2, b, a ^ 5); }
API u32 three(u32 a, u32 b) { return sum_of(3, b, a, 8) + 1; }
