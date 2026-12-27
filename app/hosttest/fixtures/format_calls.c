/* Calls with a format, for format_calls_test.py. Every function prints, and its recovered text has to print the same.
   The function `kept` is the only one that keeps a pointer, so nothing else can write to the frames. */

typedef unsigned u32;
typedef unsigned long long u64;

volatile int taken;

#ifndef HOST
#ifdef _WIN32
#define EXPORT __declspec(dllexport) __attribute__((noinline))
#else
#define EXPORT __attribute__((noinline, visibility("default")))
int printf(const char *format, ...);
int snprintf(char *to, __SIZE_TYPE__ size, const char *format, ...);
int sscanf(const char *from, const char *format, ...);
#endif
#ifdef ANDROID
int __android_log_print(int priority, const char *tag, const char *format, ...);
#endif

/* A function of the program itself. It takes unnamed arguments, and only its code says so. */
EXPORT int note_down(const char *format, ...) {
    __builtin_va_list list;
    __builtin_va_start(list, format);
    int sum = 0;
    for (; *format; ++format) if (*format == '%') sum += __builtin_va_arg(list, int);
    __builtin_va_end(list);
    return taken = sum;
}
#endif

/* Its body is known, and it changes the words that its arguments came in. */
EXPORT u32 stepped(u32 a, u32 b, u32 c) {
    volatile u32 *const own = &b;
    *own += 3;
    return a * 2 + *own + c;
}

EXPORT u32 noted(u32 a, u32 b) {
    return note_down("%d and %x at %u\n", a + 1, b, a ^ b);
}

/* This text has no conversion. Only the words on the stack can say that nothing follows it. */
EXPORT u32 plain_note(u32 a, u32 b) {
    return note_down("a plain text\n") + a * b;
}

EXPORT u32 longer_note(u32 a, u32 b) {
    return note_down("a longer call\n", a, b) + a * b;
}

/* The words of the first call are gone when the second one follows. */
EXPORT u32 one_by_one(u32 a, u32 b) {
    u32 sum = note_down("%d and %x\n", a, b);
    return sum + note_down("a plain text\n");
}

/* The second call asks for a value that nobody passes. */
EXPORT u32 missing(u32 a, u32 b) {
    u32 sum = note_down("%d first\n", a);
    return sum + note_down("%d and %d\n", b);
}

#ifndef _WIN32

EXPORT u32 three(u32 a, u32 b) {
    return printf("%d %d %d\n", b, a, 7);
}

EXPORT u32 named(u32 a, u32 b) {
    return printf("%s is %d\n", "the number", a + b * 2);
}

EXPORT u32 wide(u32 a, u32 b) {
    return printf("%llu %d %llx\n", (u64)a << 20 | b, b, ~(u64)a);
}

EXPORT u32 real(u32 a, u32 b) {
    return printf("%d %.3f\n", a, (double)b / 8);
}

EXPORT u32 many(u32 a, u32 b) {
    return printf("%d %d %d %d %d %d %d %u %x %d\n", a, b, a + 1, b * 3, a ^ b, a & 15, b & 7, a | 1, b + 9, 10);
}

EXPORT u32 mixed(u32 a, u32 b) {
    return printf("%d %lld %s %g\n", a, (u64)b << 8 | 5, "between", (double)a * 0.5);
}

EXPORT u32 reals(u32 a, u32 b) {
    double x = a, y = b;
    return printf("%g %g %g %g %g %g %g %g %g %g\n", x, y, x + 1, y + 2, x * 4, y * 5, x - 6, y - 7, x / 8, y / 16);
}

EXPORT u32 nothing(u32 a, u32 b) {
    return printf("nothing here\n") + a - b;
}

EXPORT u32 percent(u32 a, u32 b) {
    return printf("100%% of %c, %hd and %hhu\n", 'a' + a % 26, (short)b, (unsigned char)a);
}

EXPORT u32 stars(u32 a, u32 b) {
    return printf("%*d|%.*f|%-*u|\n", 12, a, 2, (double)b / 4, 8, b);
}

/* Values that are narrower than an argument, with a sign and without one. */
EXPORT u32 narrow(u32 a, u32 b) {
    return printf("%d %d %u %d\n", (signed char)a, (short)b, (unsigned char)(a ^ b), (signed char)(a + b) * 2);
}

/* Nobody knows what this format asks for, but the text shows it. */
EXPORT u32 positional(u32 a, u32 b) {
    return printf("%2$u comes before %1$u\n", a, b);
}

/* The second parameter already is where the call wants it. */
EXPORT u32 passed_on(u32 a, u32 b) {
    return printf("%d stays\n", b);
}

EXPORT u32 read_again(u32 a, u32 b) {
    return printf("%d stays\n", b) ^ b;
}

/* A text that is too short to be listed as one. */
EXPORT u32 brief(u32 a, u32 b) {
    return printf("%y", a) + b;
}

/* On 32-bit x86 the format waits where the caller has put it, unless the condition holds. */
EXPORT u32 given(const char *format, u32 b) {
    if (b & 1) format = "%d is odd\n";
    return printf(format, b);
}

/* What the format does not ask for is no argument. */
EXPORT u32 unasked(u32 a, u32 b) {
    return printf("nothing here\n", taken * a, b + 1) + b;
}

/* The two formats ask for a different number of arguments. */
EXPORT u32 fewer(u32 a, u32 b) {
    return printf(a > b ? "%d and %d\n" : "only %d\n", a, b);
}

/* Somebody else can write the format. */
#ifndef HOST
EXPORT void choose(const char **format) { *format = "%x and %x\n"; }
#endif
EXPORT u32 replaced(u32 a, u32 b) {
    const char *format = "%d and %d\n";
    if (a > b) choose(&format);
    return printf(format, a, b);
}

#ifdef __i386__
/* Calls that only an assembler writes. Nobody but the caller of `handed` knows what lies behind the text, `filled` gives
   the address of the next word away, and the word in `left_over` is what a call happened to leave in a register. */
__attribute__((used)) static const char ready[] = "a plain text\n", asking[] = "%d is not known\n";
__attribute__((naked)) EXPORT u32 handed(u32 a, u32 b) {
    __asm__("call 1f\n1: popl %eax\n leal ready-1b(%eax), %eax\n movl %eax, 4(%esp)\n jmp note_down");
}
__attribute__((naked)) EXPORT u32 filled(u32 a, u32 b) {
    __asm__("subl $12, %esp\n leal 4(%esp), %eax\n movl %eax, (%esp)\n call choose\n"
            "call 1f\n1: popl %eax\n leal ready-1b(%eax), %eax\n movl %eax, (%esp)\n call note_down\n addl $12, %esp\n ret");
}
__attribute__((naked)) EXPORT u32 left_over(u32 a, u32 b) {
    __asm__("subl $12, %esp\n call 1f\n1: popl %eax\n leal ready-1b(%eax), %eax\n movl %eax, (%esp)\n call printf@plt\n"
            "movl %edx, 4(%esp)\n call 1f\n1: popl %eax\n leal asking-1b(%eax), %eax\n movl %eax, (%esp)\n call note_down\n addl $12, %esp\n ret");
}
#elif defined(HOST)
EXPORT u32 handed(u32 a, u32 b) { return 0; }
EXPORT u32 filled(u32 a, u32 b) { return 0; }
EXPORT u32 left_over(u32 a, u32 b) { return 0; }
#elif defined(__aarch64__) && defined(__ELF__)
/* `free` returns nothing. This code asks for its result all the same, and passes it on. */
__attribute__((naked)) EXPORT void frees(void *a) {
    __asm__("stp x29, x30, [sp, #-16]!\n bl free\n cbz x0, 1f\n bl free\n1: ldp x29, x30, [sp], #16\n ret");
}
#endif

/* The format is one of two, so the text of it is not known. */
EXPORT u32 either(u32 a, u32 b) {
    return printf(a > b ? "%d is over %d\n" : "%d is under %d\n", a, b);
}

/* An argument is written on two ways. */
EXPORT u32 chosen(u32 a, u32 b) {
    const char *word = "the same";
    u32 distance = 0;
    if (a > b) { word = "more"; distance = a - b; }
    else if (a < b) { word = "less"; distance = b - a; }
    return printf("%d %s %u\n", a, word, distance);
}

/* A parameter stays where it came in, unless the condition holds. Its register is an argument either way. */
EXPORT u32 one_way(u32 a, u32 b) {
    volatile u32 place = a * 3;
    if (a & 1) b = place;
    return printf("%u %u\n", b, a);
}

/* So whoever calls that function has to pass both. */
EXPORT u32 calls_one_way(u32 a, u32 b) {
    return one_way(a + 1, b ^ 5) + 1;
}

/* Compilers join the ends of such calls. Each way has written words of its own by then. */
EXPORT u32 merged(u32 a, u32 b) {
    volatile u32 place;
    if (a > b) return printf("%d is more than %d\n", a, b);
    place = a;
    return printf("%d is not less than %d\n", b, a);
}

EXPORT u32 merged_twice(u32 a, u32 b) {
    volatile u32 place;
    u32 first = 1;
    if (a & 1) { place = b; first = 2; }
    else if (b & 1) return printf("%u and %u\n", a, b);
    return printf("%u and %u\n", first, 3);
}

EXPORT u32 loops(u32 a, u32 b) {
    u32 sum = 0;
    for (u32 n = 0; n < b % 5 + 1; ++n) sum += printf("%u of %u: %x\n", n, b % 5, a + n);
    return sum;
}

/* The second call uses the place of the first one again. */
EXPORT u32 twice(u32 a, u32 b) {
    u32 sum = printf("%d comes first\n", a);
    if (b & 1) sum += printf("%d %d comes second\n", b, a);
    return sum + printf("%s %x\n", "the last", a + b);
}

EXPORT u32 after_call(u32 a, u32 b) {
    u32 sum = stepped(a, b, 4);
    return printf("%u %u %u\n", sum, a, b);
}

EXPORT u32 written(u32 a, u32 b) {
    char text[32];
    u32 size = snprintf(text, sizeof text, "%05u/%x/%s", a % 100000, b, "end");
    return size * 256 + (unsigned char)text[0] + (unsigned char)text[size - 1];
}

EXPORT u32 scanned(u32 a, u32 b) {
    int x = 0;
    u32 y = 0;
    sscanf("12 7f", "%d %x", &x, &y);
    return x * a + y * b;
}

#ifdef ANDROID
EXPORT u32 logged(u32 a, u32 b) {
    return __android_log_print(4, "a tag", "%s has %u of %u\n", "somebody", a, b);
}
#endif

#endif
