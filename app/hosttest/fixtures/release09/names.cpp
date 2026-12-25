// The programs of this directory: code that Mint 0.9 and the present version divide or lift differently.
//
//   clang++ --target=<triple> -O1 -std=c++17 -fPIC -shared -nostdlib -fno-rtti -fuse-ld=lld -Qn
//       -Wl,-s,--build-id=none,-z,max-page-size=4096,-Bsymbolic names.cpp -o <name>.elf
//
// with NDK r28c for aarch64, x86_64, i686, armv7a (-marm, and -mthumb -O2) and riscv64. The projects
// next to them were written by the mint_headless of release 0.9 (47478ea), so neither can be made again
// with present tools. release09_names_test.py explains the names in them.
#include <stdint.h>
#define EXPORT extern "C" __attribute__((visibility("default"), noinline))
#define INNER static __attribute__((noinline))

EXPORT uint32_t outside(uint32_t value);
EXPORT void visit(uint32_t* place, uint32_t count);
extern "C" __attribute__((noreturn)) void abort(void);

static uint32_t total;
static const char* const words[] = {"none", "one", "two", "many"};

// A frame of its own and no symbol: 0.9 began it at the second instruction on AArch64 and behind
// the instruction that finds the data on 32-bit x86.
INNER uint32_t collect(const uint32_t* from, uint32_t count) {
    uint32_t kept[6];
    for (uint32_t n = 0; n < 6; ++n) kept[n] = from[n % count] + total;
    visit(kept, 6);
    total += kept[1];
    return kept[0] ^ (kept[5] >> 3);
}
// Single bits are tested, and one way does not come back.
INNER uint32_t choose(uint32_t flags, uint32_t value) {
    if (flags & 4) value += outside(value);
    if (flags & 0x100) return value * 3;
    if (value > 0xffff) abort();
    return value - (flags & 1 ? outside(flags) : total);
}
EXPORT const char* word(uint32_t count) { return words[count > 3 ? 3 : count]; }
EXPORT uint32_t bits(uint32_t first, uint64_t second) {
    uint32_t turned = (first << 7 | first >> 25) + (uint32_t)__builtin_popcountll(second);
    uint32_t swapped = __builtin_bswap32(turned) & ~first;
    return swapped + (first < 100 ? first * 3 + 5 : first * 9 - 1) + (uint32_t)(second * first >> 32);
}
EXPORT uint32_t kinds(uint32_t kind, uint32_t value) {
    switch (kind) {
        case 0: return value + 11;
        case 1: return outside(value) * 5;
        case 2: return value ^ 0x55aa;
        case 3: return choose(value, kind);
        case 4: return value >> 9;
        case 5: return outside(kind) - value;
        default: return total;
    }
}
EXPORT double scaled(double first, float second, uint32_t count) {
    double sum = first;
    for (uint32_t n = 0; n < count; ++n) sum = sum * second + outside(n);
    return sum < 0 ? -sum : sum;
}
EXPORT uint64_t gather(const uint8_t* text, uint32_t size) {
    uint64_t hash = size;
    uint32_t parts[4] = {size, size >> 2, 7, 9};
    for (uint32_t n = 0; n < size; ++n) {
        hash = hash * 31 + text[n];
        parts[n & 3] += (uint32_t)hash;
    }
    visit(parts, 4);
    return hash + collect(parts, 4) + parts[2];
}
// Two calls in one protected range.
EXPORT uint32_t guarded(uint32_t value) {
    uint32_t seen = value;
    try {
        seen += outside(value);
        seen ^= outside(seen);
    } catch (...) {
        seen = value * 7;
    }
    return seen + total;
}
