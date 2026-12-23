// Compiled evidence for the memory model (MEM-03, MEM-04). Every case mixes memory the code keeps to itself with
// memory it hands out. mint_memory_trace runs the machine code in the interpreter and plays the functions that are
// only declared here; memory_trace_test.py compares the results between the targets.
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define EXPORT __declspec(dllexport) __attribute__((noinline))
#define CALLBACK EXPORT  // Without a name nothing says that a function starts here.
#else
#define EXPORT __attribute__((noinline, visibility("default")))
#define CALLBACK HIDDEN
#endif
#define HIDDEN static __attribute__((noinline))
#if defined(__i386__)
#define CLEANS __attribute__((stdcall))  // Takes its arguments off the stack itself.
#else
#define CLEANS
#endif

// The C library.
size_t strlen(const char *text);
char *strcpy(char *to, const char *from);
char *strcat(char *to, const char *from);
char *strchr(const char *text, int byte);
int strcmp(const char *a, const char *b);
long strtol(const char *text, char **end, int base);
void *memcpy(void *to, const void *from, size_t size);
void *memmove(void *to, const void *from, size_t size);
void *memset(void *to, int byte, size_t size);
void *malloc(size_t size);
void *calloc(size_t count, size_t size);
void *realloc(void *old, size_t size);
void free(void *old);
void qsort(void *base, size_t count, size_t size, int (*compare)(const void *, const void *));
#if defined(_WIN32)
int *_errno(void);
#define ERRNO (*_errno())
#elif defined(__ANDROID__)
int *__errno(void);
#define ERRNO (*__errno())
#else
int *__errno_location(void);
#define ERRNO (*__errno_location())
#endif

// Code nothing is known about. It remembers what it is shown and writes there at once and whenever it runs again.
void outside_show(void *object, uint32_t size);
void outside_follow(void *pointer);  // Writes the word behind the pointer that is stored there.
void outside_run(void);
void outside_forget(void);           // The objects end here.
uint32_t *outside_find(void);        // The object shown last.
void outside_call(void (*callback)(void *), void *context);

EXPORT uint32_t shared_words[4] = {1, 2, 3, 4};  // outside_run writes here as well.
static uint32_t own_words[4];
static uint32_t *kept;

typedef struct Node { uint32_t value; struct Node *next; } Node;
typedef struct Box { uint32_t *inner; uint32_t words[3]; } Box;
typedef struct Six { uint32_t w[6]; } Six;

HIDDEN void fill(uint32_t *out, uint32_t from) { for (uint32_t n = 0; n < 4; ++n) out[n] = from + n * n; }
HIDDEN uint32_t *larger(uint32_t *a, uint32_t *b) { return *a > *b ? a : b; }
HIDDEN uint32_t *skip(uint32_t *a, uint32_t n) { return a + (n & 1); }
HIDDEN uint32_t *second(uint32_t *a) { a[0] ^= 1; return a + 1; }
HIDDEN void swap_words(uint32_t *a, uint32_t *b) { uint32_t t = *a; *a = *b; *b = t; }
HIDDEN void keep(uint32_t *a) { kept = a; }
HIDDEN void touch_kept(uint32_t by) { *kept += by; }

// The frame.
EXPORT uint32_t run_private(uint32_t seed) {
    uint32_t words[4] = {seed, seed + 1, seed + 2, seed + 3}, shown[4] = {0};
    outside_show(shown, sizeof shown);
    words[seed & 3] = 7;
    outside_run();
    uint32_t sum = words[0] + words[1] * 3 + shown[2];
    words[2] = sum;
    outside_run();
    sum += words[2] ^ shown[seed & 3];
    outside_forget();
    return sum;
}
EXPORT uint32_t run_helpers(uint32_t seed) {
    uint32_t a[4], b[4], extra = seed * 5;
    fill(a, seed); fill(b, 3);
    *larger(a, b) = 100;
    *skip(b + 2, seed) += 9;
    *second(a + 1) = extra;
    uint32_t sum = a[0] + a[1] * 2 + a[2] * 3 + b[0] * 5 + b[2] * 7 + b[3];
    swap_words(&a[3], &extra);
    keep(&a[1]); a[1] = 4; touch_kept(seed); sum = sum * 3 + a[1] + extra + a[3];
    kept = own_words;
    return sum;
}
EXPORT uint32_t run_aligned(uint32_t seed) {
    _Alignas(64) uint32_t block[16];
    uint32_t plain[4], cell = seed;
    fill(block, seed); fill(block + 4, 1); fill(block + 8, 2); fill(plain, seed + 1);
    outside_show(plain, sizeof plain);
    block[3] = cell + 1; plain[1] = 8;
    outside_run();
    uint32_t sum = block[3] + block[9] * 3 + plain[1] + ((uint32_t)(uintptr_t)block & 63);
    swap_words(&block[seed & 7], &cell);
    outside_forget();
    return sum * 7 + cell + block[3];
}
EXPORT uint32_t run_dynamic(uint32_t seed) {
    uint32_t fixed[4], *words = __builtin_alloca((seed & 7) * 4 + 20);
    fill(fixed, seed); fill(words, seed + 9);
    words[4] = 6; fixed[2] = 5;
    outside_show(words, 8);
    uint32_t sum = words[4] + words[0] * 3 + fixed[2] * 11;
    outside_forget();
    return sum;
}
EXPORT uint32_t run_loop(uint32_t seed) {
    uint32_t from[8], to[8], count = 0;
    for (uint32_t n = 0; n < 8; ++n) from[n] = seed + n;
    for (uint32_t *p = from, *q = to + 7; p < from + 8; ++p, --q) { *q = *p; ++count; if (*p & 1) swap_words(p, &count); }
    uint32_t sum = count;
    for (uint32_t n = 0; n < 8; ++n) sum = sum * 3 + to[n] - from[n];
    return sum;
}
EXPORT uint32_t run_overlap(uint32_t seed) {
    union { uint32_t word[2]; uint16_t half[4]; uint8_t byte[8]; } u;
    volatile uint32_t order = 1;
    u.word[0] = seed * 0x01020304u; u.word[1] = ~seed;
    u.byte[seed & 7] = 7; u.half[1] = (uint16_t)seed;
    outside_run();
    uint32_t sum = u.half[0] + u.word[1] * 3 + u.byte[2];
    u.word[1] = sum; u.byte[5] = 0;
    fill(own_words, order);
    return sum ^ u.word[1] ^ u.word[0];
}
EXPORT uint32_t run_wide(uint32_t seed) {
    uint64_t wide[3] = {seed, seed * 0x100000001ull, ~0ull}; double real[2] = {seed, 0.5};
    outside_run();
    wide[seed >> 1 & 1] += 0x1ffffffffull; real[1] += real[0];
    swap_words((uint32_t *)&wide[2], (uint32_t *)&wide[1] + 1);
    outside_run();
    return (uint32_t)(wide[0] >> 7) + (uint32_t)wide[1] * 3 + (uint32_t)(wide[2] >> 32) + (uint32_t)(wide[1] >> 32) + (uint32_t)(int32_t)(real[1] * 4);
}

// Calls that pass, return and keep addresses.
HIDDEN uint32_t many(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e, uint32_t f, uint32_t g, uint32_t h, uint32_t i, uint32_t j, uint32_t *p, uint32_t *q) {
    a += *p; *q = a + j; p = q; *p += i + b * c; q = &d; *q += h;
    return a ^ d ^ e ^ f ^ g;
}
EXPORT uint32_t run_many(uint32_t seed) {
    uint32_t in = seed, out = 5, calm = seed + 40;
    uint32_t sum = many(1, 2, 3, 4, 5, 6, seed, 8, 9, 10, &in, &out);
    out += many(seed, 1, seed, 2, seed, 3, seed, 4, seed, 5, &out, &in);
    return sum + in * 3 + out * 5 + calm;
}
HIDDEN Six turned(Six in, uint32_t by) {
    Six out;
    for (uint32_t n = 0; n < 6; ++n) out.w[n] = in.w[(n + by) & 3];
    in.w[0] = 99; own_words[2] = in.w[5];
    return out;
}
EXPORT uint32_t run_by_value(uint32_t seed) {
    Six six = {{seed, 1, 2, 3, 4, seed + 5}}, copy = turned(six, seed);
    six.w[1] = 50; copy.w[2] += turned(copy, 1).w[5];
    return six.w[0] + six.w[1] * 3 + copy.w[0] * 5 + copy.w[2] * 7 + own_words[2];
}
HIDDEN CLEANS uint32_t cleaned(uint32_t *p, uint32_t a, uint32_t b) { p[0] += a; return p[0] * b; }
HIDDEN CLEANS uint32_t cleaned_twice(uint32_t *p, uint32_t a, uint32_t b) { if (a & 1) p[1] = b; return cleaned(p, a + 1, b); }
EXPORT uint32_t run_cleaned(uint32_t seed) {
    uint32_t words[4], calm = seed + 7, last = 1;
    fill(words, seed);
    uint32_t sum = cleaned(words, 3, 5) + words[0];
    sum = sum * 3 + cleaned_twice(words + 1, seed, sum) + words[1] + words[2] * 5 + calm;
    for (uint32_t n = 0; n < (seed & 3) + 2; ++n) sum += cleaned(n & 1 ? &last : &words[n & 3], n, sum & 7);
    swap_words(&calm, &last);
    return sum + calm * 3 + last + words[0] + words[3];
}
HIDDEN uint32_t descend(uint32_t depth, uint32_t *parent) {
    uint32_t here = depth * 3;
    if (depth == 0) { *parent += 1; return 1; }
    uint32_t below = descend(depth - 1, depth & 1 ? &here : parent);
    *parent += here;
    return below + here;
}
EXPORT uint32_t run_recursive(uint32_t seed) {
    uint32_t top = seed, calm = 9;
    uint32_t sum = descend((seed & 7) + 1, &top);
    calm += seed;
    return sum * 3 + top + calm + descend(2, &calm) + calm;
}
HIDDEN uint32_t finish(uint32_t *p, uint32_t v) { p[0] += v; return p[0] ^ v; }
HIDDEN uint32_t forward(uint32_t *p, uint32_t v) { p[1] = v; return finish(p, v + 1); }
HIDDEN size_t measured(const char *text, uint32_t *out) { *out = 1; return strlen(text); }
HIDDEN void away(uint32_t *p) { p[2] = 3; outside_run(); }
EXPORT uint32_t run_tail(uint32_t seed) {
    uint32_t words[4], length, calm[2] = {seed, 2}; char text[4] = {'a', 'b', 0, 0};
    fill(words, seed);
    uint32_t sum = forward(words, seed);
    text[seed & 1] = 'c';
    sum += (uint32_t)measured(text, &length) + length + words[1];
    away(words); calm[seed & 1] += 4;
    away(words + 1);
    return sum * 3 + words[0] + words[2] + calm[0] + calm[1];
}
HIDDEN uint32_t sum_all(uint32_t count, ...) {
    va_list list; va_start(list, count);
    uint32_t sum = 0;
    for (uint32_t n = 0; n < count; ++n) { uint32_t *p = va_arg(list, uint32_t *); sum += *p + va_arg(list, uint32_t); *p = n; }
    va_end(list);
    return sum;
}
EXPORT uint32_t run_variadic(uint32_t seed) {
    uint32_t a = seed, b = 2, c = 3, calm = 4;
    uint32_t sum = sum_all(3, &a, 10u, &b, seed, &c, 30u);
    sum += sum_all(6, &a, 1u, &b, 2u, &c, 3u, &a, 4u, &b, 5u, &c, 6u);
    return sum * 5 + a + b * 3 + c * 7 + calm;
}
static uint32_t *(*const chosen[])(uint32_t *, uint32_t) = {skip, skip};
EXPORT uint32_t run_indirect(uint32_t seed) {
    uint32_t words[4], calm = seed;
    fill(words, seed);
    *chosen[seed & 1](words, seed) = 12;
    return words[0] + words[1] * 3 + calm;
}
CALLBACK void bump(void *context) { uint32_t *p = context; p[0] += 1; own_words[1] += p[0]; }
CALLBACK int compare(const void *a, const void *b) { const uint32_t *x = a, *y = b; ++own_words[3]; return *x < *y ? -1 : *x > *y; }
EXPORT uint32_t run_callbacks(uint32_t seed) {
    uint32_t words[6] = {seed, 9, 4, 7, seed ^ 5, 1}, pair[2] = {seed, 3}, calm = 6;
    own_words[1] = 2; own_words[3] = 0;
    outside_call(bump, pair); pair[1] += 5;
    qsort(words, 6, sizeof *words, compare);
    outside_call(bump, pair);
    return words[0] + words[1] * 3 + words[5] * 5 + pair[0] * 7 + pair[1] + own_words[1] + own_words[3] + calm;
}

// Pointers inside objects.
EXPORT uint32_t run_inside(uint32_t seed) {
    uint32_t hidden = seed, calm = 5; Box box = {&hidden, {1, 2, 3}};
    outside_follow(&box.inner);
    uint32_t sum = hidden + box.words[1];
    hidden = 8; calm += seed;
    outside_run();
    sum = sum * 3 + hidden + calm;
    outside_forget();
    return sum;
}
EXPORT uint32_t run_copied(uint32_t seed) {
    uint32_t hidden = seed; Box from = {&hidden, {1, 2, 3}}, to = {0, {0, 0, 0}};
    memcpy(&to, &from, sizeof to);
    hidden = 5; from.words[2] = 7; *to.inner += 9;
    uint32_t sum = hidden + to.words[2] + from.words[2] * 3;
    outside_follow(&to.inner);
    sum = sum * 3 + hidden;
    outside_forget();
    return sum;
}
EXPORT uint32_t run_found(uint32_t seed) {
    uint32_t shown[4] = {0}, calm[4];
    fill(calm, seed); fill(shown, 2);
    outside_show(shown, sizeof shown);
    shown[1] = 6; calm[1] = 7;
    outside_find()[1] = seed;
    uint32_t sum = shown[1] + calm[1] * 3;
    outside_forget();
    return sum;
}

// Registers put aside. An interception stub shows its copy to somebody who may change it; all other slots of this
// kind belong to the compiler, whatever happens to the objects next to them.
HIDDEN __attribute__((used)) void show_registers(uintptr_t *copy) { outside_show(copy, 4 * sizeof *copy); }
#if defined(__i386__)  // No argument registers.
HIDDEN uint32_t intercepted(uint32_t a, uint32_t b) {
    uintptr_t copy[4] = {a, b, a ^ b, a + b};
    show_registers(copy);
    return (uint32_t)copy[0] + (uint32_t)copy[1] * 2 + (uint32_t)copy[2] * 4 + (uint32_t)copy[3] * 8;
}
#else
HIDDEN __attribute__((naked)) uint32_t intercepted(uint32_t a, uint32_t b) {
#if defined(__aarch64__)
    __asm__("sub sp, sp, #64\n stp x0, x1, [sp]\n stp x19, x20, [sp, #16]\n stp x21, x30, [sp, #48]\n mov x0, sp\n bl show_registers\n"
            "ldp x9, x10, [sp]\n ldp x11, x12, [sp, #16]\n add w0, w9, w10, lsl #1\n add w0, w0, w11, lsl #2\n add w0, w0, w12, lsl #3\n"
            "ldp x21, x30, [sp, #48]\n add sp, sp, #64\n ret");
#elif defined(_WIN32)
    __asm__("pushq %rsi\n pushq %rbx\n pushq %rdx\n pushq %rcx\n subq $40, %rsp\n leaq 40(%rsp), %rcx\n callq show_registers\n"
            "movl 64(%rsp), %eax\n addl %eax, %eax\n addl 56(%rsp), %eax\n addl %eax, %eax\n addl 48(%rsp), %eax\n addl %eax, %eax\n addl 40(%rsp), %eax\n"
            "addq $72, %rsp\n retq");
#elif defined(__x86_64__)
    __asm__("pushq %rbp\n pushq %rbx\n pushq %rsi\n pushq %rdi\n subq $8, %rsp\n leaq 8(%rsp), %rdi\n callq show_registers\n"
            "movl 32(%rsp), %eax\n addl %eax, %eax\n addl 24(%rsp), %eax\n addl %eax, %eax\n addl 16(%rsp), %eax\n addl %eax, %eax\n addl 8(%rsp), %eax\n"
            "addq $40, %rsp\n retq");
#elif defined(__arm__)
    __asm__("push {r0, r1, r4, r5, r6, lr}\n mov r0, sp\n bl show_registers\n ldr r0, [sp]\n ldr r1, [sp, #4]\n ldr r2, [sp, #8]\n ldr r3, [sp, #12]\n"
            "add r0, r0, r1, lsl #1\n add r0, r0, r2, lsl #2\n add r0, r0, r3, lsl #3\n add sp, sp, #16\n pop {r6, pc}");
#elif __riscv_xlen == 64
    __asm__("addi sp, sp, -64\n sd a0, 0(sp)\n sd a1, 8(sp)\n sd s0, 16(sp)\n sd s1, 24(sp)\n sd ra, 56(sp)\n mv a0, sp\n call show_registers\n"
            "ld a0, 0(sp)\n ld a1, 8(sp)\n ld a2, 16(sp)\n ld a3, 24(sp)\n slli a1, a1, 1\n slli a2, a2, 2\n slli a3, a3, 3\n add a0, a0, a1\n add a0, a0, a2\n addw a0, a0, a3\n"
            "ld ra, 56(sp)\n addi sp, sp, 64\n ret");
#else
    __asm__("addi sp, sp, -32\n sw a0, 0(sp)\n sw a1, 4(sp)\n sw s0, 8(sp)\n sw s1, 12(sp)\n sw ra, 28(sp)\n mv a0, sp\n call show_registers\n"
            "lw a0, 0(sp)\n lw a1, 4(sp)\n lw a2, 8(sp)\n lw a3, 12(sp)\n slli a1, a1, 1\n slli a2, a2, 2\n slli a3, a3, 3\n add a0, a0, a1\n add a0, a0, a2\n add a0, a0, a3\n"
            "lw ra, 28(sp)\n addi sp, sp, 32\n ret");
#endif
}
#endif
EXPORT uint32_t run_saved(uint32_t seed) {
    uint32_t shown[3] = {seed, 1, 2}, a = seed * 3, b = seed ^ 21, c = seed + 9, d = seed * seed;
    outside_show(shown, sizeof shown);
    intercepted(a, b);  // What it returns depends on the width of a register.
    uint32_t sum = shown[1] * 5 + a + b * 3 + c * 7 + d;
    outside_run();
    sum += shown[2] + a * d + b * c;
    outside_forget();
    return sum;
}

// Objects of an allocator.
HIDDEN Node *push(Node *head, uint32_t value) { Node *node = malloc(sizeof *node); node->value = value; node->next = head; return node; }
EXPORT uint32_t run_list(uint32_t seed) {
    Node first = {seed, 0}, *head = 0;
    for (uint32_t n = 0; n < (seed & 7) + 2; ++n) head = push(head, seed * n + 1);
    Node *next = head->next;
    head->value = 5; next->value = 6;
    uint32_t sum = head->value * 2 + first.value;
    first.next = next;
    outside_follow(&first.next);
    sum = sum * 3 + next->value + head->value;
    outside_forget();
    while (head) { next = head->next; sum = sum * 31 + head->value; free(head); head = next; }
    return sum;
}
HIDDEN Box *boxed(uint32_t *inner) { Box *box = malloc(sizeof *box); box->inner = inner; box->words[0] = *inner; box->words[2] = 4; return box; }
EXPORT uint32_t run_boxed(uint32_t seed) {
    uint32_t hidden = seed + 1; Box *box = boxed(&hidden), *other = boxed(&box->words[1]);
    *box->inner = 3; *other->inner = 11; box->words[0] += 1;
    uint32_t sum = hidden + box->words[0] * 3 + box->words[1] * 5 + other->words[2] + box->words[2];
    outside_show(other->words, sizeof other->words);
    sum = sum * 3 + other->words[2] + box->words[2];
    outside_forget();
    free(other); free(box);
    return sum;
}
EXPORT uint32_t run_grown(uint32_t seed) {
    uint32_t *a = malloc(16), *b = calloc(4, 4);
    fill(a, seed); b[1] = 3;
    a = realloc(a, 32); a[5] = 9; b[2] = a[1];
    uint32_t sum = a[5] + a[3] * 3 + b[1] * 5 + b[2] + b[3];
    free(b); a[0] = sum; free(calloc(1, 8)); sum += a[0] * 3;
    free(a);
    return sum;
}

// The C library.
EXPORT uint32_t run_strings(uint32_t seed) {
    char text[24], copy[24]; uint32_t before = seed;
    strcpy(text, "alpha-"); text[5] = (char)('a' + (seed & 15));
    size_t length = strlen(text);
    memcpy(copy, text, length + 1);
    char *found = strchr(copy, 'p'); *found = '#';
    before += 2; strcat(copy, text + 2);
    memmove(copy + 1, copy, 5);
    int order = strcmp(text, copy);
    return before + (uint32_t)length * 100 + (uint32_t)strlen(copy) * 7 + (uint32_t)copy[3] + (uint32_t)text[2] + (order < 0 ? 1u : order > 0 ? 2u : 3u);
}
EXPORT uint32_t run_numbers(uint32_t seed) {
    char text[8] = {'1', '2', 0, 0, 0, 0, 0, 0}, *end = 0; uint32_t calm = seed;
    text[2] = (char)('0' + (seed & 7)); text[4 + (seed & 3)] = 'x';
    ERRNO = 0;
    long value = strtol(text, &end, 10);
    uint32_t code = (uint32_t)ERRNO; *end = '7';
    ERRNO = 5; calm += (uint32_t)strlen(text); code += (uint32_t)ERRNO * 3;
    ERRNO = 6; void *some = malloc(8); code += (uint32_t)ERRNO * 5; free(some);
    return (uint32_t)value + (uint32_t)(end - text) * 1000 + code + calm + (uint32_t)text[3];
}
EXPORT uint32_t run_partial(uint32_t seed) {
    uint32_t words[8];
    memset(words, 0, sizeof words); words[6] = seed; words[2] = 3;
    memset(words + 1, 1, (seed & 3) * 4);
    uint32_t sum = words[6] + words[2] * 3 + words[1];
    memset((char *)words + 26, 2, 1); words[7] = 4;
    memcpy(words + 3, words + 6, 8);
    return sum * 3 + words[6] + words[7] + words[3] + words[4] * 5;
}

// Globals.
EXPORT uint32_t run_globals(uint32_t seed) {
    own_words[0] = seed; shared_words[1] = seed + 1; kept = &own_words[3]; own_words[3] = 1;
    outside_run();
    uint32_t sum = own_words[0] * 3 + shared_words[1];
    *kept = 6; shared_words[seed & 3] = 9;
    sum += own_words[3] * 5 + shared_words[2];
    keep(&shared_words[2]); touch_kept(2); sum = sum * 3 + shared_words[2];
    kept = own_words;
    return sum;
}
