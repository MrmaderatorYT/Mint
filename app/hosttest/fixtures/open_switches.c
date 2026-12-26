// Switches that name every value they can get, so nothing in the code limits the index of their tables (BLK-44).
#include <stdint.h>
#if defined(_WIN32)
#define EXPORT __declspec(dllexport) __attribute__((noinline))
#elif !defined(EXPORT)
#define EXPORT __attribute__((visibility("default"), noinline))
#endif
// On AArch64 the entries have four bytes when the compiler cannot measure the code, and one or two otherwise.
#ifdef WIDE
#define KEEP(number) __asm__ volatile("# case " #number);
#else
#define KEEP(number)
#endif
// Four kinds of results, so that a compiler does not make a table of constants out of the cases.
#define A(number) case number: KEEP(number) return x + number * 0x101u;
#define B(number) case number: KEEP(number) return x * (number * 2u + 3u);
#define C(number) case number: KEEP(number) return x ^ (0xa5a50000u + number);
#define D(number) case number: KEEP(number) return (x >> (number & 7u)) - number;
#define ONLY default: __builtin_unreachable();

EXPORT uint32_t front(uint32_t kind, uint32_t x) {
    switch (kind) { A(0) B(1) C(2) D(3) A(4) B(5) C(6) D(7) A(8) B(9) C(10) D(11) A(12) B(13) ONLY }
}
// Longer than the code of its neighbours.
EXPORT uint32_t many(uint32_t kind, uint32_t x) {
    switch (kind) {
        A(0) B(1) C(2) D(3) A(4) B(5) C(6) D(7) A(8) B(9) C(10) D(11) A(12) B(13) C(14) D(15)
        A(16) B(17) C(18) D(19) A(20) B(21) C(22) D(23) A(24) B(25) C(26) D(27) A(28) B(29) C(30) D(31) ONLY
    }
}
// The last value leads to the first label.
EXPORT uint32_t behind(uint32_t kind, uint32_t x) {
    switch (kind) { case 14: D(0) C(1) B(2) A(3) D(4) C(5) B(6) A(7) D(8) C(9) B(10) A(11) D(12) C(13) ONLY }
}
EXPORT uint32_t gaps(uint32_t kind, uint32_t x) {
    switch (kind) { A(0) B(1) C(3) D(4) A(5) B(7) C(8) D(9) A(10) B(12) C(13) D(14) A(15) B(17) C(18) ONLY }
}
EXPORT uint32_t from_five(uint32_t x, const unsigned char *object) {
    switch (*object) { B(5) C(6) D(7) A(8) B(9) C(10) D(11) A(12) B(13) C(14) D(15) A(16) B(17) C(18) ONLY }
}
// Two tables of one function.
EXPORT uint32_t twice(uint32_t kind, uint32_t x, uint32_t other) {
    switch (kind) {
        A(0) B(1) C(2) D(3) A(4) B(5) C(6) D(7) A(8) B(9) C(10) D(11)
        case 12: x += 9; break;
        A(13)
        ONLY
    }
    switch (other) { B(10) C(11) D(12) A(13) B(14) C(15) D(16) A(17) B(18) C(19) D(20) A(21) B(22) ONLY }
}
// The cases are so long that a distance does not fit into a byte.
#define LONG(number) case number: KEEP(number) \
    for (uint32_t n = 0; n < 9; ++n) x = (x ^ values[(n + number) & 7]) * (number * 2u + 1u) + (x >> 5); \
    return x;
EXPORT uint32_t far_apart(uint32_t kind, uint32_t x, const uint32_t *values) {
    switch (kind) { LONG(0) LONG(1) LONG(2) LONG(3) LONG(4) LONG(5) LONG(6) LONG(7) LONG(8) LONG(9) LONG(10) LONG(11) LONG(12) LONG(13) ONLY }
}

#ifdef STATIC
// Without symbols only these calls lead to the functions.
volatile uint32_t sink;
void _start(void) {
    static const uint32_t values[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const unsigned char object = 5;
    sink = front(sink, 1) + many(sink, 1) + behind(sink, 1) + gaps(sink, 1) + from_five(1, &object) + twice(sink, 1, 10) + far_apart(sink, 1, values);
    for (;;) {}
}
#endif
