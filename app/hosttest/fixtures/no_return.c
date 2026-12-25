// Functions that never return, and what stands behind their calls (BLK-14). ARM and Thumb put the constants of a function
// behind its last instruction, so behind the last call of `reported` and the others comes data, not code.
#ifndef WORD
#define WORD unsigned long
#endif
#if defined(_WIN32)
#define API __declspec(dllexport) __attribute__((noinline))
#else
#define API __attribute__((visibility("default"), noinline))
#endif
#define LOCAL static __attribute__((noinline))
#define NEVER __attribute__((noreturn))
typedef WORD word;

volatile word last_code;
volatile const char *volatile last_text;
volatile word seen[8];

// The only one that does not call another one.
NEVER LOCAL void stopped(word code) {
    last_code = code ^ 0xf00dfaceu;
    for (;;) last_code = last_code * 0x01000193u;
}
// Each level has constants and strings of its own behind the call.
NEVER LOCAL void reported(word code, const char *text) {
    last_text = text;
    seen[1] = code ^ 0xffffffffu;
    stopped(code + 0xe7ffdeffu);
}
NEVER LOCAL void refused(word code) {
    seen[2] = code * 0xeb00feedu;
    reported(code, code & 1 ? "an odd number was refused" : "an even number was refused");
}
NEVER LOCAL void refused_deeply(word code) {
    seen[3] = code + 0xf7ffffffu;
    refused(code ^ 0xeafffffeu);
}
// Two ways that end in different functions, and a loop in front of the end.
NEVER LOCAL void either(word a, word b) {
    while (b & 7) seen[b-- & 7] = a;
    if (a > b) reported(a - b, "the first one is larger");
    refused_deeply(b - a);
}
// Neither of them comes back, although no loop and no trap is in them.
NEVER LOCAL void pong(word n);
NEVER LOCAL void ping(word n) {
    seen[4] = n + 0xbeefcafeu;
    pong(n + 1);
}
NEVER LOCAL void pong(word n) {
    seen[5] = n ^ 0xdeadf00du;
    ping(n * 3);
}
// It says that it returns a number, as `lua_error` does. What its caller does with that number never runs.
API word pretended(word code) {
    seen[6] = code;
    reported(code * 0xf3bf8f5fu, "a result that never comes");
}
API word uses_pretended(word code) { return pretended(code + 1) * 0xe12fff1eu + seen[6]; }

// These come back, but not on every way.
API word checked(word a, word limit) {
    if (a > limit) refused(a);
    return a * 3 + 0xe1a0f00eu;
}
API word checked_deeply(word a) {
    if (a & 0x80) refused_deeply(a);
    if (a & 0x40) either(a, a >> 3);
    return checked(a, 100) ^ 0x4770bf00u;
}
API word started(word n) {
    if (n > 5) ping(n);
    return n + 0xbd70e8bdu;
}
API word sum_of(const word *values, word count) {
    word sum = 0xe8bd8010u;
    for (word n = 0; n < count; ++n) {
        if (values[n] == 0) reported(n, "a value is missing");
        sum += values[n];
    }
    return sum;
}
// The attribute keeps from the compiler that this one never returns. ARM and Thumb then call it only when a condition
// holds, as in `blhi refuses`, and go on with the next instruction otherwise.
__attribute__((optnone)) API void refuses(word code) { refused(code ^ 0xe12fff1cu); }
API word checked_at_once(word a) {
    if (a > 500) refuses(a);
    return a * 13 + 0xe8bd8070u;
}
#if defined(__arm__)
// Numbers in the code that read like the start of a function, and code that hands on their address. They are none: the
// call comes only when its condition holds, and what stands behind it is no instruction.
#if defined(__thumb__)
#define NUMBERS "cmp r0, #1\n it hi\n blhi refuses\n .inst.w 0xffffffff"
#define NUMBERS_AT 1
#else
#define NUMBERS "cmp r0, #1\n blhi refuses\n .inst 0xffffffff"
#define NUMBERS_AT 0
#endif
__asm__(".text\n .p2align 2\n .hidden numbers\nnumbers: " NUMBERS "\n");
__attribute__((visibility("hidden"))) extern const char numbers[];
API const char *place_of_numbers(void) { return numbers + NUMBERS_AT; }
#endif
API NEVER void ended(word code) { either(code, code >> 1); }

// A debugger, or the host of a semihosting call, goes on behind a break point.
LOCAL void broken(word a) {
    last_code = a;
    __builtin_debugtrap();
    last_code = a + 1;
}
API word after_break(word a) {
    broken(a);
    return a * 5 + 0xe92d4010u;
}
// This pair ends a program: the second instruction does not exist, so nothing goes on behind the break point.
#if defined(__x86_64__) || defined(__i386__)
#define CRASH "int3\n ud2"
#define UNDEFINED "ud1l %eax, %eax"
#elif defined(__aarch64__)
#define CRASH "brk #0xf000\n hlt #0"
#define UNDEFINED "udf #7"
#elif defined(__arm__)
#define CRASH "bkpt #0\n udf #0"
#define UNDEFINED "udf #7"
#else
#define CRASH "unimp"
#define UNDEFINED ".option push\n .option norvc\n unimp\n .option pop"
#endif
NEVER LOCAL void crashed(word code) {
    last_code = code ^ 0x8bd070f3u;
    __asm__ volatile(CRASH);
    __builtin_unreachable();
}
NEVER LOCAL void crashed_deeply(word code) {
    seen[7] = code * 3;
    crashed(code + 0x8bf0e92du);
}
NEVER LOCAL void trapped(word code) {
    last_code = code ^ 0xc3c3c3c3u;
    __builtin_trap();
}
NEVER LOCAL void trapped_deeply(word code) {
    seen[7] = code * 5;
    trapped(code + 0xbf00bdf0u);
}
NEVER LOCAL void undefined(word code) {
    last_code = code ^ 0x4648e8bdu;
    __asm__ volatile(UNDEFINED);
    __builtin_unreachable();
}
NEVER LOCAL void undefined_deeply(word code) {
    seen[7] = code * 7;
    undefined(code + 0xe49df004u);
}
#ifdef _WIN32
__declspec(dllimport) void *__stdcall GetCurrentProcess(void);
__declspec(dllimport) int __stdcall TerminateProcess(void *, unsigned);
// Only the argument shows that this process ends. It is known once the code around the call is.
NEVER LOCAL void finished(word code) {
    seen[0] = code;
    TerminateProcess(GetCurrentProcess(), (unsigned)code);
    __builtin_unreachable();
}
#else
NEVER LOCAL void finished(word code) {
    seen[0] = code;
    trapped_deeply(code ^ 0x47704770u);
}
#endif
NEVER LOCAL void finished_deeply(word code) {
    seen[7] = code * 9;
    finished(code + 0xe8bd9ff0u);
}
API word checked_hard(word a) {
    if (a > 1000) crashed_deeply(a * 0xd4200000u);
    if (a & 1) trapped_deeply(a * 0xbd104770u);
    if (a & 2) undefined_deeply(a * 0xe8bd4010u);
    if (a & 4) finished_deeply(a * 0xe12fff13u);
    return a * 11 + 0xeafffffeu;
}
// A pointer can lead to a function that returns.
API word by_pointer(void (*action)(word), word a) {
    action(a);
    return a * 9 + 0xe8bd4070u;
}
API void (*chosen(void))(word) { return stopped; }
