/* Reproducible freestanding qualification program for the secondary-format
 * profiles. No libc, no startup, no host execution: every function is reached
 * from the declared entry by a direct call so a loader can discover it from the
 * entry alone, even in a container without a symbol table. The shapes stay
 * deliberately plain - one bounded loop, one pointer argument, one arithmetic
 * select - so a failure means a coverage gap, not an exotic compiler idiom. */
typedef unsigned int scope_word;

struct scope_record {
    scope_word key;
    scope_word count;
};

#define SCOPE __attribute__((noinline, used, visibility("default")))

static const scope_word scope_table[4] = {11u, 23u, 37u, 53u};
static struct scope_record scope_records[4] = {{1u, 11u}, {3u, 23u}, {5u, 37u}, {7u, 53u}};

/* Arithmetic, comparison and a select, no memory traffic. */
SCOPE scope_word scope_classify(scope_word value) {
    scope_word mixed = (value * 3u) ^ 0x55u;
    return mixed > 0x400u ? mixed - 0x400u : mixed + 7u;
}

/* Bounded loop over an argument pointer: memory, induction and a back edge. */
SCOPE scope_word scope_accumulate(const scope_word *values, scope_word count) {
    scope_word sum = 0;
    for (scope_word index = 0; index < (count & 3u); ++index)
        sum += values[index] * 3u + 1u;
    return sum;
}

/* Store through a pointer argument and read it back. */
SCOPE scope_word scope_roundtrip(scope_word *slot, scope_word key) {
    *slot = key;
    return (*slot ^ 7u) + 1u;
}

/* Declared entry: one direct call per helper. */
SCOPE scope_word scope_entry(scope_word seed) {
    return scope_classify(seed) + scope_accumulate(scope_table, seed) +
           scope_roundtrip(&scope_records[0].count, seed);
}
