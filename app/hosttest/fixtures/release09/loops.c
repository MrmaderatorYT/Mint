// Functions that begin with a loop (BLK-90). 0.9 lost the value that the loop starts with, and nothing else.
typedef unsigned int u32;
#define KEPT __attribute__((visibility("default"), noinline))

KEPT void waits(volatile u32* flag) { while (*flag) {} }

KEPT u32 last(const u32* at) {
    u32 found;
    do found = *at++; while (found > 9);
    return found * 5;
}

KEPT void adds(const u32* at, u32 sum, u32* to) {
    do sum += *at; while (*at++ != 7);
    *to = sum;
}

KEPT u32 word(u32 n) { return (n ^ n >> 7) & 0xffff; }
