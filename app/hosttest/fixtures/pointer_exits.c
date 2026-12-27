/* Functions whose last action is a call through a pointer. An optimizing compiler makes a jump of it (BLK-99). What the
   text of each one has to show is written in pointer_exits_test.py. DATA is defined for the unit with the data, so the
   compiler does not know what the pointers hold. */
typedef int (*nothing)(void);
typedef int (*pair)(int, int);
typedef int (*triple)(int, int, int);
typedef void (*event)(int);
typedef void *(*maker)(void *, int);
struct object;
struct methods { void (*first)(struct object *); int (*get)(struct object *, int); int (*put)(struct object *, int, int); };
struct object { const struct methods *table; int count; pair own; };
struct closure { int (*code)(void *, int); void *state; };
extern int plus(int, int), minus(int, int), times(int, int);

#ifdef DATA
int cell;
pair handler;
pair hooks[4];
const pair handlers[4] = {plus, minus, times, plus};
const struct closure ready = {(int (*)(void *, int))times, &cell};
#else
#define EXPORT __attribute__((noinline))
extern int cell;
extern pair handler;
extern pair hooks[4];
extern const pair handlers[4];
extern const struct closure ready;
extern void watch(void *);
extern pair find(int);

#ifdef NEWER
/* A later version of the library. The linkage table has other places and another order. */
extern int added(int, int);
EXPORT int first(int a) { return added(times(a, 4), 5) + 6; }
#endif
EXPORT int plus(int a, int b) { cell = a; return a + b; }
EXPORT int minus(int a, int b) { cell = b; return a - b; }
EXPORT int times(int a, int b) { cell = a ^ b; return a * b; }
/* The last action is an addition, so these calls stay calls. */
EXPORT int by_name(int a) { return plus(a + 18, 1330) + times(1340, a + 19); }

EXPORT int by_parameter(pair f, int a, int b) { return f(b + 1, 1700); }
EXPORT int last_parameter(int a, int b, pair f) { return f(1800, a ^ b); }
EXPORT int same_arguments(int a, int b, pair f) { return f(a, b); }
EXPORT int without_arguments(nothing f) { return f(); }
EXPORT int by_variable(int a, int b) { return handler(a + b, 1900); }
EXPORT int by_table(unsigned n, int a) { return handlers[n & 3](a + 2, 2000); }
EXPORT int by_object(struct object *o, int value) { return o->own(value * 5, 2100); }
EXPORT int by_method(struct object *o, int value) { return o->table->put(o, value + 3, 2200); }
EXPORT int by_closure(struct closure *c, int n) { return c->code(c->state, n * 3); }
EXPORT int by_constant(int n) { return ready.code(ready.state, n + 2300); }
EXPORT int by_choice(int n, pair f, pair g) { return (n > 4 ? f : g)(n - 1, 2400); }
EXPORT int by_result(int n, int a) { return find(n + 6)(a + 7, 2500); }
EXPORT int by_frame(pair f, int a) { pair kept = f; watch(&kept); return kept(a + 8, 2600); }
EXPORT int after_loop(struct object *o, int n) { int sum = 0; for (int i = 0; i < n; ++i) sum ^= o->count + i; return o->table->get(o, sum); }
EXPORT int on_two_ways(int n, triple f) { if (n > 9) cell = 1; else n += 11; return f(n, n * 7, 2700); }
EXPORT void *a_pointer(maker f, void *place) { return f(place, 2800); }
EXPORT void no_result(event f, int a) { cell = a; f(a + 2900); }
EXPORT int by_known(int n, int a) { return (n ? plus : minus)(a + 9, 3000); }
EXPORT int by_empty_table(unsigned n, int a) { return hooks[n & 3](a, 3200); }
EXPORT int in_a_case(unsigned n, pair f, int a) {
    switch (n) {
        case 0: cell = 5; return a;
        case 1: return a * 3;
        case 2: cell = a; return 11;
        case 3: return f(a + 12, 3100);
        case 4: return a ^ 13;
        case 5: cell = 14; return a - 15;
        default: return 0;
    }
}
/* These jumps stay in the function. */
EXPORT int by_label(unsigned n, int a) {
    static const void *const places[] = {&&one, &&two, &&three};
    goto *places[n];
one: return a + cell;
two: cell = a; return 16;
three: return a * 17;
}
EXPORT int by_handed_label(int n, int a) {
    const void *place = n ? &&one : &&two;
    watch(&place);
    goto *place;
one: return a + cell;
two: cell = a; return 18;
}
#endif
