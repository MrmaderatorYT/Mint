// Compiled for ARM and Thumb these functions return, call at their end and store under a condition. The host compiles
// them as well and says what they return.
#define KEPT __attribute__((noinline))

KEPT int helper(int a, int b) { return a * 3 + (b ^ 5); }
KEPT int third(int a, int b, int c) { return a - b * c; }

int tail_unless(int a, int b) {
    if (a != 5) return third(a, b, 3);
    return b;
}

int tail_two(int a, int b) {
    if (a > 5) return helper(a, b);
    if (b > 5) return third(b, a, 2);
    return a + b;
}

int early(int a, int b) {
    if (a == 0) return b;
    return helper(a, b) + helper(b, a);
}

int early_two(int a, int b) {
    if (a < 0 || b == 7) return -1;
    return helper(b, a) ^ third(a, b, a);
}

int stored(int a, int b) {
    volatile int slot[2] = {a, b};
    if (a > b) {
        slot[0] = b;
        slot[1] = a + 1;
    } else {
        slot[1] = a - 1;
    }
    return slot[0] * slot[1];
}

int stored_once(int a, int b) {
    volatile int slot = b;
    if (a == 7) slot = a + b;
    return slot + a;
}

// In Thumb code the condition also takes the frame down in front of the return, and the other way ends with a call.
int checked(int a, int b, int c) {
    int found = helper(a, b);
    if (__builtin_expect(found != c, 0)) return third(a, b, helper(a, c));
    return found;
}
