// Optimized debug data: location lists, split ranges, nested inlining, every kind of location (DBGDATA-02).
#include <stdint.h>
#define EXPORT __attribute__((visibility("default"), noinline))
struct node { struct node* next; uint32_t key; uint16_t flags; int64_t value; };
typedef uint32_t (*visitor)(const struct node*, uint32_t);
uint32_t matrix_global = 7;
static uint32_t matrix_static[4] = {1, 2, 3, 4};

static inline __attribute__((always_inline)) uint32_t mix(uint32_t left, uint32_t right) {
    uint32_t mixed = left * 31 + right;
    return mixed ^ (mixed >> 7);
}
static inline __attribute__((always_inline)) uint32_t twice_mixed(uint32_t seed) {
    uint32_t once = mix(seed, 11);
    return mix(once, seed);
}
EXPORT uint32_t walk(const struct node* list, visitor visit, uint32_t limit) {
    uint32_t total = matrix_global;
    for (uint32_t index = 0; list && index < limit; ++index, list = list->next) {
        uint32_t result = visit(list, index);
        total = mix(total, result);
        if (list->flags & 4) { int64_t wide = list->value - index; total += (uint32_t)(wide >> 3); }
    }
    return total;
}
EXPORT __attribute__((cold)) void reject(uint32_t code) { matrix_static[code & 3] = code; }
EXPORT uint32_t nested(uint32_t first, uint32_t second) {
    if (__builtin_expect(first == 0x5eed, 0)) { reject(second); return twice_mixed(second); }
    uint32_t kept = twice_mixed(first);
    for (uint32_t step = 0; step < 4; ++step) kept += matrix_static[step] * twice_mixed(second + step);
    return kept;
}
EXPORT int64_t aggregate(struct node value, int32_t* out) {
    struct node copy = value;
    copy.key += 3; *out = (int32_t)copy.key;
    const uint32_t constant = 42;
    return copy.value * constant + copy.flags;
}
