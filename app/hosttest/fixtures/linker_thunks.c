// Jumps that the linker leads through a few instructions of its own (BLK-28). In Thumb code every jump to an import needs
// them, because the stub is ARM code. On ARM and AArch64 a target that is too far away needs them as well.
#ifndef WORD
#define WORD unsigned long
#endif
#define API __attribute__((visibility("default"), noinline))
#define LOCAL static __attribute__((noinline))
#ifdef __arm__
#define ARM __attribute__((target("arm")))
#define THUMB __attribute__((target("thumb")))
#else
#define ARM
#define THUMB
#endif
#ifdef __ELF__
#define FAR __attribute__((section(".text_far"), noinline))
#else
#define FAR __attribute__((noinline))
#endif
typedef WORD word;

extern word dep_next(word a);
extern void dep_note(word *at, word value);
extern void free(void *);
extern __SIZE_TYPE__ strlen(const char *);
extern void exit(int);  // Not declared as a function that never returns: the compiler ends `stops` with a jump.

API word passes(word a) { return dep_next(a + 3); }
API void notes(word *at, word value) { at[1] = value; dep_note(at, value + 1); }
API void drops(void **at) { free(*at); }
API word measures(const char *text) { return strlen(text + 1); }
API void stops(int code) { exit(code + 1); }
API word checked(word a) {
    if (a > 100) stops((int)a);
    return a * 3;
}
// Only its address leads here, and it ends with the jump that `passes` ends with.
LOCAL word hidden(word a) { return dep_next(a ^ 5); }
API void gives(word (**slot)(word)) { *slot = hidden; }

// Functions of the same file in the other instruction set, and far away.
LOCAL ARM word in_arm(word a) { return a * 7 + 1; }
LOCAL THUMB word in_thumb(word a) { return a * 9 + 2; }
FAR static word away(word a) { return a * 11 + 4; }
API THUMB word to_arm(word a) { return in_arm(a + 1); }
API ARM word to_thumb(word a) { return in_thumb(a + 2); }
API word to_away(word a) { return away(a + 3); }
FAR API word back(word a) { return to_arm(a + 5); }
API word uses(word a) { return in_arm(a) + in_thumb(a) + away(a); }
