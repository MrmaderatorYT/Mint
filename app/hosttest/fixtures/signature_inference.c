// Calls whose signatures are known from the source. The analyzer sees only the machine code; the driver
// compares what it infers with the storage the declared types use (ABI-03).
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned u32; typedef unsigned long long u64; typedef long word;
#define EXPORT __attribute__((visibility("default"), noinline))
#define KEEP __asm__ volatile("" ::: "memory")
typedef struct { word first, second; } Pair;
typedef struct { float x, y, z; } Point;
typedef struct { word values[6]; } Large;
extern int sink(int); extern volatile int state;

EXPORT int twelve(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j, int k, int l) { return a + 2 * b - c + 3 * d - e + 5 * f - g + 7 * h - i + 9 * j - k + 11 * l; }
EXPORT word pointers(const word *a, const int *b, const u8 *c) { return a[1] + b[2] + c[3]; }
EXPORT int narrow(u8 a, u16 b, int c) { return a * 3 + b * 5 + c; }
EXPORT int stack_tail(word a, word b, word c, word d, word e, word f, word g, word h, word i, const int *j) { return (int)(a + b + c + d + e + f + g + h + i) + j[2]; }
EXPORT double doubles(double a, double b) { return a * b + 1.0; }
EXPORT float floats(float a, float b, float c) { return a * b - c; }
EXPORT double mixed(int a, double b, const int *c, float d) { return (double)a * b + (double)c[1] * (double)d; }
EXPORT double nine(double a, double b, double c, double d, double e, double f, double g, double h, double i) { return a - b + c - d + e - f + g - h + i; }
EXPORT Pair make_pair(word a, word b) { Pair r = { a + b, a - b }; return r; }
EXPORT word use_pair(Pair p, word scale) { return p.first * scale + p.second; }
EXPORT float use_point(Point p) { return p.x * p.y + p.z; }
EXPORT Large make_large(word seed) { Large r; for (int n = 0; n < 6; ++n) r.values[n] = seed * (n + 3); return r; }
EXPORT void no_result(int *p, int v) { p[3] = v * 5; }
EXPORT int no_parameters(void) { return state * 7; }
// The unnamed arguments must not become parameters.
EXPORT int sum(int count, ...) { __builtin_va_list list; __builtin_va_start(list, count); int s = 0; while (count-- > 0) s += __builtin_va_arg(list, int); __builtin_va_end(list); return s; }
// The value waits in memory or a preserved register while another call runs.
EXPORT int spilled(int a, word b, const int *c) { int s = sink(a); KEEP; return s + (int)b + c[1] + a; }
// A parameter that only passes through.
EXPORT word forwards(const word *a, const int *b, const u8 *c) { return pointers(a, b, c) + 1; }
EXPORT double forwards_double(double a, double b) { return doubles(a, b) - 2.0; }

// Callers. Two paths, phis, conflicting widths and results that only a caller explains.
EXPORT int call_twelve(int a, int b) { int x = a > b ? a * 3 : sink(b); int s = twelve(x, a, b, 3, 4, 5, 6, 7, x + 8, a > 5 ? b : 9, 10, x); return s + twelve(1, 2, 3, 4, 5, 6, 7, 8, b, 10, a, 12); }
EXPORT int call_stack_tail(word a, const int *p) { return stack_tail(1, 2, 3, 4, 5, 6, 7, 8, a, p) + stack_tail(a, 2, 3, 4, 5, 6, 7, 8, 9, a > 4 ? p : p + 7); }
EXPORT int call_narrow(const u8 *p, u64 wide) { return narrow(p[0], (u16)wide, (int)wide) + narrow((u8)wide, 7, p[4]); }
EXPORT double call_doubles(double a, int flag) { double v = flag ? a * 3.0 : (double)sink(flag); return doubles(v, a) + doubles(4.0, v) * forwards_double(a, v); }
EXPORT float call_floats(const float *p) { return floats(p[0], p[1], p[2]) * 2.0f + floats(p[3], 1.5f, p[0]); }
EXPORT double call_mixed(int a, double b, const int *c) { return mixed(a + 1, b, c, 2.5f) + 1.0; }
EXPORT double call_nine(double a) { return nine(a, 2, 3, 4, 5, 6, 7, 8, a * 9.0) + 1.0; }
EXPORT word call_pair(word a) { Pair p = make_pair(a, 5); return use_pair(p, 3) + p.second; }
EXPORT float call_point(float a) { Point p = { a, 2.0f, a * 3.0f }; return use_point(p) + 1.0f; }
EXPORT word call_large(word a) { Large l = make_large(a); return l.values[2] + l.values[5]; }
EXPORT int call_rest(int *p) { no_result(p, 4); int s = sum(3, p[0], 2, 1); return s + no_parameters() + spilled(s, 3, p) + (int)forwards((word *)p, p, (u8 *)p); }
