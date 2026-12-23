// Handlers and destructors that depend on what the protected calls left behind (DBGDATA-05).
// `step` may throw, `quiet` never does; the harness supplies both.
extern "C" int step(int value);
extern "C" int quiet(int value) noexcept;
extern "C" int wide(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j);
#ifndef EXPORT
#define EXPORT extern "C" __attribute__((visibility("default"), noinline))
#endif

EXPORT int staged(int n, int m) {
    int stage = n;
    try {
        step(n);
        stage = step(m);
        step(stage);
        stage = 5;
        step(n + m);
    } catch (...) { return stage; }
    return 0;
}
EXPORT int forked(int n, int m) {
    int stage = n;
    try {
        if (m & 1) { step(n); stage = m; } else { step(m); stage = 7; }
        step(stage);
    } catch (...) { return stage + 1; }
    return 0;
}
EXPORT int looped(int n, int m) {
    int total = m;
    for (int i = 0; i < (n & 7); ++i) {
        try { total += step(i + m); total ^= step(total); } catch (...) { total = total * 3 + i; }
    }
    return total;
}
EXPORT int mixed(int n, int m) {
    int kept = quiet(n);
    try {
        kept += quiet(m);
        kept += step(kept);
        kept -= quiet(kept);
        kept = step(kept);
    } catch (...) { kept ^= 0x55; quiet(kept); }
    return kept;
}
EXPORT int nested(int n, int m) {
    int state = 1;
    try {
        state = step(n);
        try { state += step(state); } catch (...) { state *= 3; step(state); }
        state += m;
        step(state);
    } catch (...) { return -state; }
    return state;
}
// Enough arguments for some of them to be pushed: a handler finds the stack without them.
EXPORT int stacked(int n, int m) {
    int kept[4] = {quiet(n), quiet(m), quiet(n + 1), quiet(m + 1)};
    int* volatile place = kept;
    int state = n;
    try {
        state = wide(n, m, 3, 4, 5, 6, 7, 8, 9, 10);
        place[1] += step(state);
        state = wide(state, 1, 2, 3, 4, 5, 6, 7, 8, m);
    } catch (...) { return place[1] + kept[2] * 3 + state; }
    return place[3] + kept[0] + state;
}
struct Guard {
    int* slot; int value;
    __attribute__((always_inline)) ~Guard() { *slot += value; quiet(*slot); }
};
EXPORT int cleaned(int n, int m) {
    int slot = m;
    {
        Guard guard{&slot, n};
        guard.value = step(n);
        guard.value += step(guard.value);
    }
    return slot;
}
EXPORT int rethrown(int n, int m) {
    int state = n;
    try { state = step(m); step(state); } catch (...) { quiet(state); throw; }
    return state;
}
EXPORT int typed(int n, int m) {
    int state = n;
    try { step(n); state = m; step(m); } catch (int thrown) { return thrown * 100 + state; } catch (...) { return -1; }
    return state;
}
