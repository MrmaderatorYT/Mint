// Callers of functions that no file defines. Compiled by unknown_results_test.py, never executed.
#define EXPORTED __attribute__((visibility("default")))
#define KEPT __attribute__((noinline))

extern double real_of(int);
extern float single_of(int);
extern int word_of(int);
extern void nothing_of(int);

typedef float Vector __attribute__((vector_size(16)));
struct Pair { double left, right; };

// The answer of a comparison is one byte of the register that also returns integers.
EXPORTED int asks_real(int n) { return real_of(n) > 1.5; }
EXPORTED int asks_single(int n) { return single_of(n) > 1.5f; }
EXPORTED int asks_word(int n) { return word_of(n) > 3; }
EXPORTED int asks_both(int n) { return real_of(n) < real_of(n + 1); }

EXPORTED void keeps_real(double* to, int n) { *to = real_of(n) * 2.0; }
EXPORTED void keeps_single(float* to, int n) { *to = single_of(n) * 2.0f; }
EXPORTED void keeps_word(int* to, int n) { *to = word_of(n) + 1; }

EXPORTED KEPT double hands_real(int n) { return real_of(n); }
EXPORTED KEPT float hands_single(int n) { return single_of(n); }
EXPORTED double checks_real(int* flag, int n) { double found = real_of(n); if (*flag) nothing_of(n); return found; }

EXPORTED double adds_reals(int n) { double sum = 0; for (int k = 0; k < n; ++k) sum += real_of(k); return sum; }
EXPORTED int counts_reals(int n) { int count = 0; for (int k = 0; k < n; ++k) if (real_of(k) > 0.5) ++count; return count; }
EXPORTED void chooses_real(double* to, int n) { double value = n > 3 ? real_of(n) : *to; to[1] = value + 1.0; if (value < 2.0) nothing_of(n); }

// A number in the register that would return one says nothing about a word that is handed on.
EXPORTED int hands_word(float* to, int n) { int found = word_of(n); to[0] = (float)n; return found; }
EXPORTED int checks_word(double* to, int n) { int found = word_of(n); to[0] = n / 3.0; if (to[1] > 2.0) nothing_of(n); return found; }

// What a function without a result leaves in the register of the first argument is no value, whoever is called next.
extern void empty_of(void);
extern int any_of(void);
static KEPT void clears(int* to) { to[0] = 0; to[3] = 5; }
EXPORTED void runs(int* to) { clears(to); empty_of(); }
// A result can be meant for the next function, though, so it keeps its line.
EXPORTED KEPT int finds_word(int* to) { to[1] = 6; return to[2]; }
EXPORTED void leaves_word(int* to) { finds_word(to); empty_of(); }
EXPORTED void leaves_any(int* to) { to[4] = 8; any_of(); empty_of(); }

// Numbers that are calculated between calls of a function without a result.
EXPORTED void scales(double* to, int n) {
    for (int k = 0; k < n; ++k) {
        double value = to[k] * 3.0 + 1.0;
        nothing_of(k);
        to[k] = to[k] < value ? to[k] / 7.0 : to[k] - value;
    }
}
EXPORTED void rounds(float* to, double from, int n) { nothing_of(n); to[0] = (float)(to[1] * 2.0f); to[2] = (float)n / to[1]; }

// The copy goes through the registers for numbers. The function returns a word.
EXPORTED int copies(struct Pair* to, const struct Pair* from, int n) { *to = from[n]; if (n > 5) nothing_of(n); return n + 1; }
EXPORTED void copies_only(struct Pair* to, const struct Pair* from, int n) { if (n > 5) nothing_of(n); else to[1] = from[n]; to[0] = from[2]; }

// The result is an argument of the next call, which gets another number beside it.
static volatile float kept[2];
static KEPT void takes(float first, float second) { kept[0] = first; kept[1] = second; }
EXPORTED int passes_single(int n) { takes(single_of(n), 1.5f); return n; }

// Somebody else can read what this function got as well. The first number is a float all the same, and the second one
// must not get lost.
extern void numbers_of(float, float);
static KEPT void gives(float first, float second) { numbers_of(first, second); kept[0] = first; }
EXPORTED int passes_on(int n) { gives(single_of(n), 1.5f); return n; }
EXPORTED void gives_two(const float* from) { gives(from[0] * 2.5f, from[1] * 3.5f); }
EXPORTED void gives_behind(const float* from, int n) { nothing_of(n); gives(from[0] * 2.5f, from[1] * 3.5f); }
EXPORTED void gives_late(const float* from) { gives(from[0] / from[2] * 2.5f, from[1] * 3.5f); }

// The length goes along, but nobody reads it.
extern void text_of(const char*);
extern unsigned long length_of(const char*);
EXPORTED KEPT void shows(const char* text, unsigned long length) { (void)length; text_of(text); }
EXPORTED void measures(const char* text) { shows(text, length_of(text)); }

// The other file gets its arguments in the integer registers or on the stack where its convention knows no others. So
// this function has no more parameters than its number.
extern int words_of(int, int, int, int);
static KEPT void notes(float value) { kept[0] = value; words_of(1, 2, 3, 4); }
EXPORTED void gives_note(const float* from) { notes(from[0] * 2.5f); }

// Nobody reads these numbers, but the called functions are known.
EXPORTED int drops(int n) { hands_real(n); hands_single(n); return n; }

#ifdef PACKED
// Two numbers come back in one register, and only the second one goes on.
struct Two { float first, second; };
extern struct Two pair_of(int);
EXPORTED int passes_second(int n) { takes(1.5f, pair_of(n).second); return n; }
#endif

#ifdef BESIDE
// The number and the answer that is calculated from it are the result, each in a register of its kind.
struct Found { double value; int above; };
EXPORTED struct Found finds(const double* from, int n) { double value = from[n] * 2.25; struct Found found = {value, value > 0.5}; return found; }
#endif

#ifdef VECTORS
extern Vector vector_of(int);
EXPORTED void keeps_vector(Vector* to, int n) { *to = vector_of(n); }
EXPORTED void adds_vector(Vector* to, int n) { *to = vector_of(n) + *to; }
EXPORTED float takes_part(int n) { return vector_of(n)[2]; }
EXPORTED Vector checks_vector(int* flag, int n) { Vector found = vector_of(n); if (*flag) nothing_of(n); return found; }
#endif
