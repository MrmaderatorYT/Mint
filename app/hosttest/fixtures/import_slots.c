// Calls of functions from other libraries (BLK-23). The loader puts their addresses into pointers. The same source is
// linked twice: every call loads its pointer itself, or goes through a stub that does.
#ifndef IMPORT
#define IMPORT extern
#endif
#ifdef _WIN32
#define API __declspec(dllexport) __attribute__((noinline))
#else
#define API __attribute__((visibility("default"), noinline))
#endif
#define SEPARATE __attribute__((nomerge))  // Two calls stay two calls.
typedef __UINTPTR_TYPE__ word;
typedef __SIZE_TYPE__ size;
#if defined(SLOTS) && !defined(_WIN32)
// The compiler cannot follow this pointer. So every target loads it, also the ones where -fno-plt changes nothing.
#define LOADED(function) ({ __typeof__(&function) pointer = function; __asm__("" : "+r"(pointer)); pointer; })
#else
#define LOADED(function) function
#endif

IMPORT word dep_mix(word a, word b, word c);
IMPORT word dep_next(word a);
IMPORT word dep_other(word a);
IMPORT void dep_note(word *at, word value);
IMPORT void *memcpy(void *to, const void *from, size count);
IMPORT size strlen(const char *text);
IMPORT void exit(int) __attribute__((noreturn));
#ifdef _WIN64
IMPORT void ExitProcess(unsigned) __attribute__((noreturn));
#define LEAVE LOADED(ExitProcess)
#else
#define LEAVE LOADED(exit)
#endif

API word one(word a) { return LOADED(dep_mix)(0, a, 7) + 1; }
API word three(word a) {
    word (*mix)(word, word, word) = LOADED(dep_mix);
    const word x = mix(a, 1, 2), y = mix(x, a, 3);
    return x + y + mix(y, 0, a);
}
API word in_loop(word a, word count) {
    word (*mix)(word, word, word) = LOADED(dep_mix);
#pragma clang loop unroll(disable)
    for (word i = 0; i < (count & 7); ++i) a = mix(a, i, 3);
    return a;
}
API word last(word a) { return LOADED(dep_next)(a + 5); }
API word either_way(word a) {
    if (a & 1) SEPARATE return LOADED(dep_next)(a + 1);
    SEPARATE return LOADED(dep_mix)(a, 1, 2);
}
API void noted(word *at, word value) {
    LOADED(dep_note)(at, value + 1);
    at[1] += value;
}
API size copied(char *to, const char *from) {
    const size count = LOADED(strlen)(from);
    LOADED(memcpy)(to, from, count + 1);
    return count;
}
API word stops(word a) {
    if (a > 100) LOADED(exit)(3);
    return a + 1;
}
// Nothing follows the call of a function that does not return, except the next function.
API void stops_last(word a) {
    LOADED(dep_note)(0, a);
    LEAVE(1);
}
API word behind(word a) { return a ^ 0x55; }

// The pointer itself is a value here.
API word kept(word *at) {
    word (*next)(word) = LOADED(dep_next);
    *at = (word)next;
    return next(3);
}
// Two imports can arrive, so the call has no name.
API word chosen(word a) {
    word (*pick)(word) = a & 1 ? LOADED(dep_next) : LOADED(dep_other);
    return pick(a) + 1;
}
#ifndef _WIN32
// The loader fills this variable as well, but the program can point it somewhere else.
static word (*current)(word) = dep_next;
API void replace(word (*with)(word)) { current = with; }
API word variable(word a) { return current(a) + 1; }
#endif
