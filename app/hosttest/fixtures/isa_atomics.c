/* Atomic operations at every width a mode has, for the instruction inventory (ISA-01). */
#include <stdint.h>

#define OPERATIONS(T, name) \
    T name##_load(T *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); } \
    void name##_store(T *p, T v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); } \
    T name##_exchange(T *p, T v) { return __atomic_exchange_n(p, v, __ATOMIC_ACQ_REL); } \
    T name##_add(T *p, T v) { return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST); } \
    T name##_and(T *p, T v) { return __atomic_fetch_and(p, v, __ATOMIC_RELAXED); } \
    T name##_or(T *p, T v) { return __atomic_fetch_or(p, v, __ATOMIC_ACQUIRE); } \
    T name##_xor(T *p, T v) { return __atomic_fetch_xor(p, v, __ATOMIC_RELEASE); } \
    int name##_swap_if(T *p, T *e, T v) { return __atomic_compare_exchange_n(p, e, v, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE); }

OPERATIONS(uint8_t, u8)
OPERATIONS(uint16_t, u16)
OPERATIONS(uint32_t, u32)
#if __SIZEOF_POINTER__ == 8
OPERATIONS(uint64_t, u64)
#endif

void fence(void) { __atomic_thread_fence(__ATOMIC_SEQ_CST); }
