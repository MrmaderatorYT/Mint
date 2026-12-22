/* What only a PE image has: delay imports, imports by number, TLS callbacks, exception handlers (FMT-03).
   Linked with container_matrix.c without a C runtime, so the few symbols the compiler expects are here. */
#define EXPORT __declspec(dllexport)
typedef unsigned long long u64;
typedef void(__stdcall *tls_callback)(void *, unsigned long, void *);

int _fltused = 1;
extern int delayed_first(int);
extern int delayed_second(int);
extern __declspec(dllimport) int numbered(int);

#if defined(_WIN64)
#define WORD u64
#else
#define WORD unsigned long
__asm__(".globl __tls_array\n__tls_array = 44");
#endif
unsigned long _tls_index;
static volatile int attached;
static void __stdcall first_callback(void *a, unsigned long reason, void *b) { attached += (int)reason; }
static void __stdcall second_callback(void *a, unsigned long reason, void *b) { attached ^= (int)reason; }
#pragma section(".CRT$XLA", read)
#pragma section(".CRT$XLB", read)
#pragma section(".CRT$XLZ", read)
__declspec(allocate(".CRT$XLA")) const tls_callback callbacks_begin = first_callback;
__declspec(allocate(".CRT$XLB")) const tls_callback callbacks_next = second_callback;
__declspec(allocate(".CRT$XLZ")) const tls_callback callbacks_end = 0;
#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
__declspec(allocate(".tls")) char _tls_start = 0;
__declspec(allocate(".tls$ZZZ")) char _tls_end = 0;
#pragma section(".rdata$T", read)
__declspec(allocate(".rdata$T")) const struct { WORD start, end, index, callbacks; unsigned long zero, flags; } _tls_used = {
    (WORD)&_tls_start, (WORD)&_tls_end, (WORD)&_tls_index, (WORD)&callbacks_begin, 0, 0};

void *__stdcall __delayLoadHelper2(const void *descriptor, void **slot) { return *slot; }
int __stdcall start(void *instance, unsigned long reason, void *reserved) { return 1; }

EXPORT int calls_delayed(int a) { return delayed_first(a) + delayed_second(a + 1); }
EXPORT int calls_numbered(int a) { return numbered(a) + 1; }
EXPORT int unnamed_export(int a) { return a * 5; }

#if defined(_WIN64)
int __C_specific_handler(void *record, void *frame, void *context, void *dispatcher) { return 1; }
void __chkstk(void) {}
extern void uses(void *);
#pragma optimize("", off)
void uses(void *p) { *(volatile char *)p = 1; }
#pragma optimize("", on)
/* A handler with a scope table. */
EXPORT int guarded(int *p) {
    int result = 0;
    __try { result = *p + delayed_first(*p); } __except (result == 0) { result = -1; }
    return result;
}
EXPORT int finally(int *p) {
    int result = 1;
    __try { result += delayed_first(*p); } __finally { attached = result; }
    return result;
}
/* Prologues that need the large forms of the unwind codes. */
EXPORT int big_frame(int a) { char space[0x12345]; uses(space); return space[a & 1023]; }
EXPORT int very_big_frame(int a) { char space[0x123456]; uses(space); return space[a & 1023]; }
EXPORT double saves_vectors(double a, double b, int n) {
    double x = a * b, y = a + b, z = a - b, w = a / b;
    for (int i = 0; i < n; ++i) { x += delayed_first(i); y *= x; z -= y; w += z; }
    return x + y + z + w;
}
EXPORT int dynamic_frame(int n) { char *p = __builtin_alloca(n); uses(p); return p[n - 1] + delayed_second(n); }
#endif
