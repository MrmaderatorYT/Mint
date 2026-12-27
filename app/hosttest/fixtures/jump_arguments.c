// Functions that end with a jump to another one (BLK-96). That one finds the arguments on the stack where the caller of the
// first function has put them. jump_arguments_test.py builds this for Windows and Linux. The word in front of a function says
// what its text has to show:
//   EXACT   every parameter, and no remark that there can be more
//   OPEN    every parameter or that remark, because nobody knows how many the last function takes
//   TAKEN   OPEN, but on 32-bit Windows the last function takes its arguments off the stack, which tells how many there are
//   CALLER  the calls of these functions with every argument, or with the remark that some can be missing
// Without `dllimport` a program for Windows calls an import through a small function of the linker that only jumps to it.
#define EXACT __attribute__((noinline))
#define OPEN __attribute__((noinline))
#define TAKEN __attribute__((noinline))
#define CALLER
#ifdef _WIN32
#define STD __stdcall
#else
#define STD
#endif
typedef __SIZE_TYPE__ size;

// In another file, so that the code here has to load the pointer.
extern int cell;
extern int (*pointer)(int, int, int);
// Nobody knows these.
int none0(void);
int some3(int, int, int);
int some9(int, int, int, int, int, int, int, int, int);
int STD takes3(int, int, int);
int STD takes2(int, int);
int STD takes1(int);
// These have a contract.
void *memcpy(void *, const void *, size);
int printf(const char *, ...);

EXACT int known2(int a, int b) { cell += a * b; return a - b; }
EXACT int known12(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j, int k, int l) {
    cell += a * b + c * d + e * f + g * h;
    return i * j - k * l;
}
EXACT int jumps2(int a, int b) { cell++; return known2(a, b); }
EXACT int jumps12(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j, int k, int l) {
    cell++;
    return known12(a, b, c, d, e, f, g, h, i, j, k, l);
}
EXACT int swaps(int a, int b) { return known2(b, a); }
EXACT int reads_second(int a, int b) { cell += b; return known2(a, b); }
EXACT int reads_behind(int a, int b, int c) { cell += c; return known2(a, b); }
EXACT int third(int a, int b) { cell += 3; return known2(a, b); }
EXACT int second(int a, int b) { cell += 2; return third(a, b); }
EXACT int first(int a, int b) { cell += 1; return second(a, b); }
EXACT int either(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j, int k, int l) {
    if (cell & 1) return known2(a, b);
    return known12(a, b, c, d, e, f, g, h, i, j, k, l);
}
// A circle of jumps.
EXACT int turns(int a, int b, int c);
EXACT int returns(int a, int b, int c) { cell -= 1; return turns(a, b, c); }
EXACT int turns(int a, int b, int c) { if (cell > c) return returns(a, b, c); return a * b; }
#if defined(_WIN32)
// The library is known here, so a contract counts the arguments.
EXACT void *copies(void *to, const void *from, size count) { cell++; return memcpy(to, from, count); }
#endif

OPEN int jumps3(int a, int b, int c) { cell++; return some3(a, b, c); }
OPEN int jumps9(int a, int b, int c, int d, int e, int f, int g, int h, int i) { cell++; return some9(a, b, c, d, e, f, g, h, i); }
OPEN int reads3(int a, int b, int c) { cell += b; return some3(a, b, c); }
OPEN int moves3(int a, int b, int c) { return some3(c, a, b); }
OPEN int follows3(int a, int b, int c) { cell += 7; return jumps3(a, b, c); }
OPEN int perhaps3(int a, int b, int c) { if (cell & 1) return known2(a, b); return some3(a, b, c); }
OPEN int points3(int a, int b, int c) { cell++; return pointer(a, b, c); }
// The unnamed arguments are not counted.
OPEN int prints(const char *format, int a, int b) { cell++; return printf(format, a, b); }
TAKEN int STD removes3(int a, int b, int c) { cell++; return takes3(a, b, c); }
TAKEN int STD removes1(int a) { cell += a; return takes1(a); }
// Nobody else calls that one, so nothing shows how many it takes.
OPEN int STD removes2(int a, int b) { cell++; return takes2(a, b); }

CALLER int calls_known(int a) { return jumps2(a, 13) + swaps(a, 14) + reads_second(a, 15) + reads_behind(a, 16, 17) + first(a, 18); }
CALLER int calls_jumps12(int a) { return jumps12(a, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) + 1; }
CALLER int calls_either(int a) { return either(1, a, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12) + turns(a, 19, 20); }
#if defined(_WIN32)
CALLER int calls_copies(int a, int b) { int x = a; return *(int *)copies(&x, &cell, b); }
#endif
CALLER int calls_jumps3(int a) { return jumps3(a, 21, a + 5) + 1; }
CALLER int calls_jumps9(int a) { return jumps9(a, 22, a + 5, 23, 24, 25, 26, 27, 28) + 1; }
CALLER int calls_reads3(int a) { return reads3(a, 31, a + 5) + 1; }
CALLER int calls_moves3(int a) { return moves3(a, 32, a + 5) + 1; }
CALLER int calls_follows3(int a) { return follows3(a, 33, a + 5) + 1; }
CALLER int calls_perhaps3(int a) { return perhaps3(a, 34, a + 5) + 1; }
CALLER int calls_points3(int a) { return points3(a, 35, a + 5) + 1; }
CALLER int calls_prints(int a) { return prints("%d", a, 36) + 1; }
CALLER int calls_removes3(int a) { return removes3(a, 41, a + 5) + 1; }
CALLER int calls_removes1(int a) { return removes1(a ^ 42) + 1; }
CALLER int calls_removes2(int a) { return removes2(a, 44) + 1; }
// Straight to the functions that nobody knows.
CALLER int calls_some(int a) { return some3(a, 51, a + 5) + some9(1, a, 52, 53, 54, 55, 56, 57, 58); }
CALLER int calls_takes3(int a) { return takes3(a, 61, a + 5) + 1; }
CALLER int calls_takes1(int a) { return takes1(a + 62) + 1; }
CALLER int calls_none(void) { return none0() * 3; }
