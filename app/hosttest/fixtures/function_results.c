// What functions return, in every way compilers leave it for the caller. No function is declared
// for the engine. function_results_test.py knows the result of each and compares.
typedef unsigned int u32;
typedef unsigned long long u64;
#if defined(__UINTPTR_TYPE__)
typedef __UINTPTR_TYPE__ word;
#endif

#ifdef _WIN32
#define EXPORT __declspec(dllexport) __attribute__((noinline))
#elif !defined(EXPORT)
#define EXPORT __attribute__((visibility("default"), noinline))
#endif
// The call stays in front of the return instead of becoming a jump.
#if defined(__clang__)
#define LAST_CALL __attribute__((disable_tail_calls))
#else
#define LAST_CALL __attribute__((optimize("no-optimize-sibling-calls")))
#endif

EXPORT void clear(word* p) { p[0] = 0; p[1] = 1; }
EXPORT word work(word v) { return v * 3 + 1; }
EXPORT double half(double v) { return v * 0.5; }
EXPORT float half_single(float v) { return v * 0.5f; }

// A register of the caller that was only copied is a result.
EXPORT word* same_after_call(word* p, word flag) { clear(p); if (flag & 1) clear(p + 2); return p; }
EXPORT word second_after_call(word* p, word v) { clear(p); return v; }
EXPORT word* next_after_call(word* p) { clear(p); return p + 1; }
EXPORT word same_second(word* p, word v) { p[1] = v; return v; }
EXPORT word same_first(word v, word* p) { p[1] = v; return v; }

// The last call leaves it, or leaves nothing.
EXPORT LAST_CALL word value_of_call(word v) { return work(v + 1); }
EXPORT LAST_CALL word value_of_chain(word v) { return value_of_call(v ^ 5); }
EXPORT LAST_CALL void nothing_of_call(word* p) { clear(p + 1); }
EXPORT LAST_CALL void nothing_of_chain(word* p) { clear(p); nothing_of_call(p + 1); }
EXPORT word value_of_jump(word v) { return work(v + 2); }
EXPORT void nothing_of_jump(word* p) { clear(p + 2); }
EXPORT LAST_CALL void maybe_called(word* p, word v) { if (v > 3) clear(p + 1); }
EXPORT LAST_CALL word chosen_call(word* p, word v) { if (v > 3) return work(v); clear(p); return 7; }
EXPORT LAST_CALL word steps(word* p, word n) { if (n == 0) return 5; p[0] = n; return steps(p, n >> 1); }
EXPORT LAST_CALL void walk(word* p, word n) { if (n == 0) return; p[n & 3] = n; walk(p, n >> 1); }

// Nothing in the code of these two reads the argument. It stays in its register, and the code that a pointer names gets it.
word (*volatile handler)(word);
EXPORT word handed_on(word v) { return handler != 0 ? handler(v) : v; }
EXPORT void handed_over(word v) { if (handler != 0) handler(v); }

// `limited` leaves the first argument in its register, but only because it passes that on when it fails.
EXPORT void refuse(word* p, word v) { p[0] = v; __builtin_trap(); }
EXPORT void limited(word* p, word v, word limit) { if (v > limit) refuse(p, v); }
EXPORT void reserved(word* p, word v) { if (v & 1) { limited(p, v & 15, 64); p[0] = v; } p[1] = v; }

// `stopped` never comes back. A jump there says nothing about the result of the other way, and the compiler is not told.
#if defined(__clang__)
#define UNSEEN __attribute__((optnone))
#else
#define UNSEEN
#endif
EXPORT UNSEEN word stopped(word* p, word v) { p[0] = v; for (;;) {} }
EXPORT word only_stopped(word* p, word v) { return stopped(p + 1, v + 1); }
EXPORT word value_or_stop(word* p, word v) { if (v == 0x56) return only_stopped(p, v); return v * 5; }

#ifndef _WIN32
// The same with a function of the C library.
extern void exit(int);
EXPORT void ended(int code, word v) { if (v > 64) exit(code); }
EXPORT LAST_CALL void finished(word* p, word v) { p[1] = v; if (v & 1) ended(3, v & 15); }
#endif

// Computed by the function itself.
EXPORT word sum(word* p, word n) { word s = 0; for (word i = 0; i < (n & 3); ++i) s += p[i]; return s; }
EXPORT word larger(word a, word b) { return a > b ? a : b; }
EXPORT word constant_result(word* p) { p[2] = 9; return 77; }
EXPORT word from_real(double v) { return v > 3.0 ? 4 : 2; }
// Mixed with an address in the frame like the number that guards it on Windows, but for the caller.
EXPORT word seeded(word* p, word v) { volatile word here = v; return (p[0] + v) ^ (word)&here; }

// Written to memory only.
EXPORT void add_to(word* p, word v) { p[1] += v; }
EXPORT void fill(word* p, word v) { for (word i = 0; i < 4; ++i) p[i] = v + i; }
// Eight bytes from the frame. One instruction can load both words and free the frame.
EXPORT LAST_CALL u64 long_filled(word v) { union { word words[4]; u64 number; } found; fill(found.words, v); return found.number; }
EXPORT LAST_CALL void store_real(double* p, double v) { p[1] = half(v); }
EXPORT void scale(double* p, double v) { p[0] = p[0] * v; p[1] = p[1] * v; }

// In a floating-point register.
EXPORT LAST_CALL double real_after_call(word* p, double v) { clear(p); return v * 0.25; }
EXPORT double real_loaded(double* p) { return p[1]; }
EXPORT float single_loaded(float* p) { return p[1]; }
EXPORT double real_constant(word* p) { p[1] = 3; return 2.75; }
EXPORT LAST_CALL double real_of_call(double v) { return half(v + 1.0); }
EXPORT double real_of_jump(double v) { return half(v + 2.0); }
EXPORT LAST_CALL float single_of_call(float v) { return half_single(v + 1.0f); }
EXPORT double larger_real(double a, double b) { return a > b ? a + b : b; }
// One way copies a whole register. Only the other one shows how wide the number is.
EXPORT LAST_CALL float single_chosen(float a, float b) { if (a > b) return b; return half_single(a); }
EXPORT LAST_CALL double real_chosen(double a, double b) { if (a > b) return b; return half(a); }
/* One way leaves the first number where it came. */
EXPORT double picked(double a, double b) { return handler == 0 ? b : a; }
/* The number and a word are computed from each other. The word can lie in the register that returns integers. */
EXPORT double stepped(double v, word n) { for (word i = 0; i < (n & 3); ++i) v = v * 0.5 + (int)(v * 0x1p-12); return v; }
EXPORT double widened(float v) { return v; }
EXPORT float narrowed(double v) { return (float)v; }
// The pointer is only tested, the result of the call goes to the caller.
EXPORT LAST_CALL double real_checked(word* p, double v) { double r = half(v); if (p[0] == 0x55) { p[1] = work(3); __builtin_trap(); } return r; }

// All of a vector register.
#if defined(__aarch64__) || defined(__x86_64__) || defined(__ARM_PCS_VFP)
typedef u32 vector __attribute__((vector_size(16)));
EXPORT vector vector_loaded(vector* p) { return p[1]; }
EXPORT vector vector_added(vector a, vector b) { return a + b; }
EXPORT LAST_CALL vector vector_of_call(vector a, vector b) { return vector_added(b, a); }
EXPORT LAST_CALL vector vector_chosen(vector a, vector b) { if (a[0] == 3) return b; return vector_added(b, a); }
EXPORT void vector_copied(vector* p) { p[0] = p[2]; }
#endif
#ifdef _WIN32
int _fltused = 1;
#endif
