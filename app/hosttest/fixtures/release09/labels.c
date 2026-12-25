// Code that only a table of labels leads to. Mint 0.9 began a function at each of these labels, the
// present version takes them for parts of run(). One of them has a way back to its first instruction.
//
//   clang --target=<triple> -O2 -fPIC -shared -nostdlib -fuse-ld=lld -Qn
//       -Wl,-s,--build-id=none,-z,max-page-size=4096,-Bsymbolic labels.c -o labels-<name>.elf
//
// with NDK r28c for aarch64 and x86_64. The projects are made like those of names.cpp.
#include <stdint.h>
#define EXPORT __attribute__((visibility("default"), noinline))

EXPORT uint32_t outside(uint32_t value);

static const char* const words[] = {"none", "one", "two", "many"};
EXPORT const char* word(uint32_t count) { return words[count > 3 ? 3 : count]; }

EXPORT uint32_t run(const uint8_t* code, uint32_t value) {
    static const void* const steps[] = {&&stop, &&add, &&twice, &&half, &&call, &&mix};
    uint32_t count = 0;
    goto *steps[*code];
add:
    value += code[1] * 3u;
    code += 2;
    goto *steps[*code];
twice:
    value = value * 2 + count;
    if (++count < code[1]) goto twice;
    code += 2;
    goto *steps[*code];
half:
    value = (value >> 1) ^ code[1];
    code += 2;
    if (value > 0xffff) goto half;
    goto *steps[*code];
call:
    value = outside(value) + count;
    code += 1;
    goto *steps[*code];
mix:
    count = value ^ (code[1] | (uint32_t)code[2] << 8);
    value = (value << 5 | value >> 27) + count;
    code += 3;
    goto *steps[*code];
stop:
    return value - count;
}
