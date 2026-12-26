// Functions that nothing leads to except their address, next to addresses that are no functions. The image has no
// symbols and no unwind tables. address_entries_test.py knows both kinds and counts what is found, missed and invented.
#define HIDDEN static __attribute__((noinline, used))
#ifdef _WIN32
#define EXPORT __declspec(dllexport) __attribute__((noinline))
int _fltused = 1;
#else
#define EXPORT __attribute__((noinline, visibility("default")))
#endif
typedef int (*Handler)(int);
struct Task { Handler run; int value; };
static volatile int seen;
Handler slot;

HIDDEN int by_call(int v) { seen = v; return v + 1; }
HIDDEN int by_argument(int v) { seen = v * 3; return v + 2; }
HIDDEN int by_store(int v) { seen = v * 5; return v + 3; }
HIDDEN int by_table_a(int v) { seen = v * 7; return v + 4; }
HIDDEN int by_table_b(int v) { seen = v * 9; return v + 5; }
HIDDEN int by_return(int v) { seen = v * 11; return v + 6; }
HIDDEN int by_choice_a(int v) { seen = v * 13; return v + 7; }
HIDDEN int by_choice_b(int v) { seen = v * 15; return v + 8; }
HIDDEN int by_field(int v) { seen = v * 17; return v + 9; }
HIDDEN int by_compare(int v) { seen = v * 19; return v + 10; }
static const Handler table[] = {by_table_a, by_table_b};
HIDDEN int by_jump_a(int v) { seen = v * 27; return v + 14; }
HIDDEN int by_jump_b(int v) { seen = v * 29; return v + 15; }
HIDDEN int by_jump_c(int v) { seen = v * 31; return v + 16; }
static const Handler jumps[] = {by_jump_a, by_jump_b, by_jump_c};
HIDDEN int by_label_call(int v) { seen = v * 33; return v + 17; }
HIDDEN __attribute__((noreturn)) void by_label_end(int v) { for (;;) seen = v; }
HIDDEN int by_label_switch(int v);

// 32-bit ARM code has constants behind the last call. Read as code they can go on into the next function.
static const char* volatile last;
HIDDEN __attribute__((noreturn)) void by_last_call(int v) { for (;;) seen = v * 37; }
EXPORT __attribute__((noreturn)) void expire(int v) { last = "too late"; by_last_call(v); }
HIDDEN int by_label_behind(int v) { seen = v * 35; return v + 18; }

EXPORT int use(Handler f, int v) { return f(v) + 1; }
EXPORT int perform(const struct Task* task) { return task->run(task->value) + 2; }

// Only a function that is itself known by its address leads to the next three.
HIDDEN int by_chain_call(int v) { seen = v * 21; return v + 11; }
HIDDEN int by_chain_argument(int v) { seen = v * 23; return v + 12; }
HIDDEN int by_chain_store(int v) { seen = v * 25; return v + 13; }
HIDDEN int by_chain(int v) { slot = by_chain_store; return by_chain_call(v) + use(by_chain_argument, v); }

// On many machines a call leaves the address behind it in a register. The code there looks like a function that ends
// with a jump to another one.
HIDDEN int by_tail(int v) { v = by_call(v); return use(slot, v); }

// It clears registers that it has saved before. A processor can do that with a computation that names them, as `xor` does.
HIDDEN int by_count(int v) {
    int sum = 0;
    for (int n = 0; n < (v & 3); ++n) sum += use(slot, n);
    return sum + 19;
}

// The compiler does not set the register of `part` when the first condition does not hold. The second one is the same.
HIDDEN int by_condition(int v) {
    int part;
    if (seen) part = use(slot, v);
    v = use(slot, v + 1);
    if (seen) seen = part;
    return v + 20;
}

// Only words of the data name these. The call of the first one does not return, so what is behind it does not belong to it.
HIDDEN __attribute__((noreturn)) void by_table_end(int v) { last = "at the end"; by_last_call(v + 1); }
HIDDEN int by_table_count(int v) {
    int sum = 1;
    for (int n = 0; n < (v & 3); ++n) sum -= use(slot, sum ^ n);
    return sum + 21;
}
HIDDEN int by_table_condition(int v) {
    int part;
    if (seen) part = seen * 39;
    v += seen;
    if (seen) seen = part;
    return v + 22;
}
static const Handler others[] = {(Handler)by_table_end, by_table_count, by_table_condition};

// The cases are places in this function. Their addresses are in a table, too.
HIDDEN int by_switch(int v) {
    switch (v) {
        case 0: seen = 5; return 17;
        case 1: seen = v + 6; return use(slot, 3);
        case 2: seen = 7; return 23;
        case 3: seen = v * 8; return use(slot, 9);
        case 4: seen = 9; return 31;
        case 5: seen = v ^ 10; return use(slot, 27);
        case 6: seen = 11; return 43;
        case 7: seen = v - 12; return use(slot, 81);
        default: return -1;
    }
}

// This one has a table as well, and only a label calls it.
HIDDEN int by_label_switch(int v) {
    switch (v) {
        case 3: seen = 13; return 19;
        case 4: seen = v + 14; return use(slot, 5);
        case 5: seen = 15; return 29;
        case 6: seen = v * 16; return use(slot, 15);
        case 7: seen = 17; return 37;
        case 8: seen = v ^ 18; return use(slot, 45);
        case 9: seen = 19; return 47;
        case 10: seen = v - 20; return use(slot, 135);
        default: return -2;
    }
}

// A jump leaves this function, so its table has functions.
EXPORT int dispatch(unsigned op, int v) { return jumps[op](v); }

// The address of this table comes from two places, and a loop leads back to the jumps. The table is longer than a page,
// so the page of what follows it begins in its middle. The last call does not return, and constants can follow it.
EXPORT int repeat(const unsigned short* code, int v) {
    static const void* const targets[1024] = {[0 ... 1020] = &&add, &&call, &&leave, &&stop};
    const void* const* from = targets;
    __asm__ volatile("" : "+r"(from));
#define AGAIN goto *from[*code++ % 1024]
    AGAIN;
add: v += *code++; AGAIN;
call: v = use(slot, v); from = targets; __asm__ volatile("" : "+r"(from)); AGAIN;
leave: return v;
stop: by_label_end(v);
}

// These jumps stay in the function. Three of their targets call the functions that nothing else leads to.
EXPORT int interpret(const unsigned char* code, int v) {
    static const void* const targets[] = {&&add, &&twice, &&call, &&negate, &&choose, &&behind, &&leave};
#define NEXT goto *targets[*code++ % 7]
    NEXT;
add: v += *code++; NEXT;
twice: v *= 2; seen = v; NEXT;
call: v = use(slot, v); NEXT;
negate: v = by_label_call(-v); NEXT;
choose: v = by_label_switch(v); NEXT;
behind: v = by_label_behind(v); NEXT;
leave: return v;
}

// The address of a place in this function is handed on, as lock checkers do.
EXPORT int noted(int v) {
    seen = v;
here:
    return use((Handler)&&here, v);
}

// Data between the functions. It is read, and its address is handed on like that of a function. The text fills
// whole words: RISC-V can only align from there.
#if defined(_WIN32) && defined(__i386__)
#define LABEL(name) ".globl _" #name "\n_" #name ":\n"
#else
#define LABEL(name) ".globl " #name "\n" #name ":\n"
#endif
__asm__(".text\n .p2align 4\n"
    LABEL(numbers) " .long 3, 1, 4, 1, 5, 9, 2, 6\n"
    LABEL(message) " .asciz \"the address of a text is not a function\"\n .p2align 4\n"
    LABEL(ratios) " .long 0, 0x3ff80000, 0, 0x40040000, 0x9999999a, 0x3fb99999, 0, 0xc0100000\n .p2align 4\n");
#ifndef _WIN32
#define NEAR __attribute__((visibility("hidden")))
#else
#define NEAR
#endif
extern NEAR const int numbers[8];
extern NEAR const char message[];
extern NEAR const double ratios[4];

EXPORT int length(const char* text) { int n = 0; while (text[n]) ++n; return n; }
EXPORT double second(const double* values) { return values[1]; }

EXPORT Handler chosen(void) { return by_return; }
EXPORT int start(int v) {
    struct Task task = {by_field, v};
    slot = by_store;
    v += by_call(v) + use(by_argument, v) + table[v & 1](v) + use(v & 2 ? by_choice_a : by_choice_b, v) + perform(&task);
    if (slot == by_compare) v += 5;
    return v + use(by_chain, v) + use(by_tail, v) + use(by_switch, v) + use(by_count, v) + use(by_condition, v) + others[v & 1](v) + numbers[v & 7] + length(message) + (int)second(ratios);
}
