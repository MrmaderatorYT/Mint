// Stack storage of every kind that source locals can have (TYPE-01).
#include <stdint.h>
#ifndef EXPORT
#define EXPORT __attribute__((visibility("default"), noinline))
#endif

EXPORT uint32_t plain_locals(uint32_t first, uint32_t second) {
    uint32_t total = first + 3;
    uint32_t scaled = second * 5;
    if (total > scaled) total -= second;
    return total ^ scaled;
}
// Two variables in one slot when the compiler shares it, two slots otherwise.
EXPORT void fill_pair(uint32_t* pair, uint32_t seed) { pair[0] = seed * 7; pair[1] = seed ^ 0x55; }
EXPORT uint32_t reused_slot(uint32_t first, uint32_t second) {
    uint32_t result = 0;
    { uint32_t left[2]; fill_pair(left, first); result += left[0] - left[1]; }
    { uint32_t right[2]; fill_pair(right, second); result ^= right[0] + right[1]; }
    return result;
}
// Accesses of different widths to the same bytes.
EXPORT uint32_t overlapping(uint32_t first, uint32_t second) {
    volatile union { uint64_t whole; uint32_t half[2]; uint8_t byte[8]; } view;
    view.whole = ((uint64_t)first << 32) | second;
    view.byte[5] = (uint8_t)second;
    return view.half[1] + view.byte[0];
}
// The address leaves the function, so a store through the pointer changes the local.
EXPORT void bump_local(uint32_t* place, uint32_t by) { *place += by; }
EXPORT uint32_t escaping(uint32_t first, uint32_t second) {
    uint32_t counter = first;
    bump_local(&counter, second);
    uint32_t seen = counter;
    bump_local(&counter, seen);
    return counter * 3 + seen;
}
// One variable with several live ranges.
EXPORT uint32_t split_ranges(uint32_t first, uint32_t second) {
    uint32_t value = first * 9;
    uint32_t sum = value >> 3;
    value = second + 17;
    for (uint32_t step = 0; step < (second & 7); ++step) { sum += value; value = value * 3 + step; }
    value = sum ^ first;
    return value + sum;
}
EXPORT uint32_t spilled(uint32_t first, uint32_t second) {
    uint32_t a = first + 1, b = second + 2, c = first ^ 3, d = second ^ 4, e = first * 5, f = second * 6, g = first - 7, h = second - 8;
    a = a * b + c; b = b * c + d; c = c * d + e; d = d * e + f; e = e * f + g; f = f * g + h; g = g * h + a; h = h * a + b;
    bump_local(&a, h); bump_local(&d, a);
    return a ^ (b << 1) ^ (c << 2) ^ (d << 3) ^ (e << 4) ^ (f << 5) ^ (g << 6) ^ (h << 7);
}
struct point { int32_t x; int32_t y; };
EXPORT int32_t structure(int32_t first, int32_t second) {
    volatile struct point at;
    at.x = first; at.y = second;
    int16_t narrow = (int16_t)((uint32_t)first + (uint32_t)second);
    return (int32_t)((uint32_t)at.x * 3 - (uint32_t)at.y + (uint32_t)narrow);
}
