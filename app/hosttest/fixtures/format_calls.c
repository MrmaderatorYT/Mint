/* Calls with a format, for format_calls_test.py. Every function prints, and its recovered text has to print the same.
   The function `kept` is the only one that keeps a pointer, so nothing else can write to the frames. */

typedef unsigned u32;
typedef unsigned long long u64;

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

volatile int taken;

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
