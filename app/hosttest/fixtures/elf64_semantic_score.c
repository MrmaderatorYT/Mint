#include <stdint.h>

uint32_t mint_score(uint32_t input) {
    return (input ^ UINT32_C(53)) + UINT32_C(7);
}

uint32_t mint_shift(uint32_t input, uint32_t count) {
    return (uint32_t)((int32_t)input >> (count & UINT32_C(31)));
}
