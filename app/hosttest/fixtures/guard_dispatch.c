// BLK-102. Two translation units so the compiler sees neither the initial
// contents of the runtime slot nor the target of the ordinary call.
#define EXPORT __declspec(dllexport)
typedef int (*pair)(int, int);

#ifdef RUNTIME
typedef void (*dispatch)(void);
static void placeholder(void) {}
#if defined(NAMED)
EXPORT dispatch __guard_dispatch_icall_fptr;
#elif defined(WRITABLE)
dispatch __guard_dispatch_icall_fptr;
#else
dispatch const __guard_dispatch_icall_fptr = placeholder;
#endif

#ifndef NAMED
// The linker writes the VA of the dispatch slot at byte 120 of the x64
// load configuration. The pointer in the preceding field only checks a call.
extern const char __guard_fids_table, __guard_fids_count, __guard_flags;
static dispatch const check = placeholder;
struct Config {
    unsigned size;
    unsigned char padding[108];
    dispatch const *check, *slot;
    const void *table, *count, *flags;
    unsigned char rest[168];
};
const struct Config _load_config_used = {
    sizeof(struct Config), {0},
#ifdef CHECK_ONLY
    &__guard_dispatch_icall_fptr, 0,
#else
    &check, &__guard_dispatch_icall_fptr,
#endif
    &__guard_fids_table, &__guard_fids_count, &__guard_flags, {0}
};
#endif

extern pair ordinary;
EXPORT int unguarded(int a) { return ordinary(a, 2300) + 1; }
#else
pair ordinary;
EXPORT int in_middle(pair f, int a) { return f(a, 1800) + 1; }
EXPORT int at_end(pair f, int a) { return f(a, 1900); }
EXPORT int from_object(pair *p, int a) { return (*p)(a, 2000); }
EXPORT int twice(pair f, pair g, int a) {
    int first = f(a, 2100);
    return first + g(a, 2200);
}
#endif
