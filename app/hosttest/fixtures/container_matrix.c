/* One program with every loader feature an ordinary library has (FMT-02, FMT-03, FMT-04).
   container_matrix_test.py builds it for each container; nothing here is executed. */
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#define THREAD __declspec(thread)
#define IMPORT __declspec(dllimport)
#else
#define EXPORT __attribute__((visibility("default")))
#define THREAD __thread
#define IMPORT
#endif
#define LOCAL __attribute__((noinline))

extern int imported_first(int);
extern int imported_second(const char *, int);
extern IMPORT int imported_data[4];

EXPORT int exported_value = 7;
#if !defined(_WIN32)
EXPORT
#endif
THREAD int thread_value = 3;
static THREAD int thread_zero[8];
static int zeroed[4096];
static volatile int started; /* Written at run time, so constructors stay functions. */
static const char *const names[] = {"alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta"};
static LOCAL int leaf(int a) { return a * 3 + zeroed[a & 4095]; }
static LOCAL int other(int a) { zeroed[a & 4095] = a; return a ^ thread_zero[a & 7]; }
typedef int (*callback)(int);
/* Relative fixups, some next to each other and some with gaps. */
callback table[] = {leaf, other, 0, leaf, other, leaf};
struct entry { long key; callback run; const char *name; };
struct entry entries[] = {{1, leaf, "one"}, {2, other, "two"}, {3, imported_first, "three"}, {4, 0, 0}, {5, other, "five"}};
#if !defined(_WIN32) /* not a constant there: the loader fills the import table only */
int *address_of_import = &imported_data[2];
#else
#define address_of_import (&imported_data[2])
#endif
int *address_of_export = &exported_value;

EXPORT int exported_function(int index, int a) {
    if (index < 5 && entries[index].run) a += entries[index].run(a);
    if (table[a & 3]) a += table[a & 3](index);
    thread_value += a;
    return a + imported_second(names[a & 7], a) + imported_data[1];
}
EXPORT int exported_other(int a) { return imported_first(a) + imported_first(a + 1) + *address_of_import; }

#if defined(__ELF__)
__attribute__((constructor)) static void start_first(void) { started = 1; }
__attribute__((constructor)) static void start_second(void) { started += 2; }
__attribute__((destructor)) static void finish(void) { started = 0; }
extern __attribute__((weak)) int maybe_missing(int);
EXPORT int calls_weak(int a) { return maybe_missing ? maybe_missing(a) : a; }
int protected_value __attribute__((visibility("protected"))) = 9;
void _start(void) { exported_function(1, 2); for (;;) {} }
#endif

#if defined(__APPLE__)
__attribute__((constructor)) static void start_first(void) { started = 1; }
__attribute__((destructor)) static void finish(void) { started = 0; }
/* A weak definition is bound again at load time. */
__attribute__((weak)) EXPORT int replaceable(int a) { return a - 1; }
int (*address_of_replaceable)(int) = replaceable;
extern __attribute__((weak_import)) int maybe_missing(int);
EXPORT int calls_weak(int a) { return maybe_missing ? maybe_missing(a) + replaceable(a) : a; }
/* A cleanup gives the function a personality and an LSDA. */
static void release(int *p) { started = *p; }
EXPORT int with_cleanup(int a) { __attribute__((cleanup(release))) int held = a; return imported_first(a) + held; }
int main(void) { return exported_function(1, 2) + with_cleanup(3); }
#endif
