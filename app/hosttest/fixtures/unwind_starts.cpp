// Functions that only the unwind table of an ARM library names (BLK-46). It is linked from three files. PART says which.
typedef unsigned u32;
#define HIDDEN extern "C" __attribute__((used, noinline, visibility("hidden")))
#define EXPORT extern "C" __attribute__((noinline, visibility("default")))
extern "C" void outside(u32);
extern "C" [[noreturn]] void stops(u32);

struct Guard {
    u32 value;
    ~Guard() { outside(value); }
};

// A table in the code. Its section gets an entry, too, unless the code in front of it cannot unwind either.
#define WORDS(part) __asm__(".section .text.words,\"ax\",%progbits\n .balign 4\n words" #part ":\n" \
                            " .long 0x01234567, 0x89abcdef, 0x00112233, 0x44556677\n .text\n");
#define TABLE(part) WORDS(part)
TABLE(PART)

#if PART == 1
EXPORT u32 first(u32 v) { outside(v); return v + 1; }
HIDDEN u32 alone_calls(u32 a, u32 b) { outside(a); return a * b + 7; }
// This entry leads to a table with a landing pad.
HIDDEN u32 alone_guard(u32 a) { Guard guard{a}; outside(a + 1); return a ^ 5; }
// Only the entry of the next function shows that the last call here does not come back.
EXPORT void ends(u32 v) { if (v == 3) stops(v); outside(v); stops(v + 1); }
HIDDEN u32 alone_behind(u32 a) { outside(a ^ 9); return a - 3; }
#elif PART == 2
// The function in front of these has a name and can have the other mode.
HIDDEN u32 alone_loop(u32 a) { u32 sum = 0; for (u32 n = 0; n < a; ++n) { outside(n); sum += n * a; } return sum; }
// A word in the data names these, too.
HIDDEN u32 held(u32 a) { outside(a + 3); return a * 5; }
HIDDEN u32 held_leaf(u32 a) noexcept { return a * 13 + 1; }
extern "C" __attribute__((used, visibility("hidden"))) u32 (*const words_of[])(u32) = {held, held_leaf};
static volatile u32 ready;
extern "C" __attribute__((constructor, visibility("hidden"))) void held_first() { outside(4); ready = 1; }
extern "C" __attribute__((destructor, visibility("hidden"))) void held_last() { outside(10); ready = 2; }
// Nothing leaves this one by an exception, so its entry tells nothing but the address.
HIDDEN u32 alone_choice(u32 a, u32 b) noexcept { return a > b ? a - b : b * 5; }
// Half of the files start here.
HIDDEN void enters() { outside(5); outside(6); for (;;) outside(7); }
// The table of these jumps comes from two places and is too long for a list. Only a label calls from_label.
HIDDEN u32 from_label(u32 a) noexcept { return a * 21 + 5; }
HIDDEN u32 alone_goto(const unsigned short* code, u32 a) {
    static const void* const LABELS[1024] = {[0 ... 1020] = &&one, &&two, &&three, &&three};
    const void* const* from = LABELS;
    __asm__ volatile("" : "+r"(from));
#define AGAIN goto *from[*code++]
    AGAIN;
one: a += *code++; AGAIN;
two: outside(from_label(a)); from = LABELS; __asm__ volatile("" : "+r"(from)); AGAIN;
three: return a;
}
// These words stand right behind the table of the labels.
HIDDEN u32 held_behind(u32 a) noexcept { return a * 17 + 2; }
extern "C" __attribute__((used, visibility("hidden"))) u32 (*const words_behind[])(u32) = {held_behind, held_behind};
EXPORT u32 second(u32 v) { outside(v + 2); return v * 3; }
HIDDEN u32 alone_leaf(u32 a) noexcept { return a * 31 + 7; }
#else
// Read as words this looks like ARM code in Thumb mode, too. Only the functions in front of it tell the mode.
#if defined(__thumb__)
#define MODE " .thumb_func\n"
#else
#define MODE
#endif
#define FUNCTION(name, code) __asm__(".text\n .balign 4\n .globl " name "\n .hidden " name "\n .type " name ", %function\n" MODE name ":\n .fnstart\n" code " .fnend\n");
FUNCTION("alone_pairs", " push {r4, lr}\n .save {r4, lr}\n ldrd r2, r3, [r0]\n strd r2, r3, [r1]\n ldrd r2, r3, [r0, #8]\n strd r2, r3, [r1, #8]\n pop {r4, pc}\n")
FUNCTION("alone_copy", " .cantunwind\n mov r12, r1\n ldrd r2, r3, [r0]\n strd r2, r3, [r12]\n bx lr\n")
#endif
