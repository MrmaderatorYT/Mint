// Ordinary compiler output around calls and frames (ISA-02). Read, never run.
#include <stdint.h>

#define EXPORT __attribute__((noinline, visibility("default")))

void abort(void) __attribute__((noreturn));
extern uint32_t shared_counter;
uint32_t shared_counter = 7;
static uint32_t private_table[4] = {3, 1, 4, 1};

EXPORT uint32_t callee_two(uint32_t a, uint32_t b) { return a * 9 ^ b; }
EXPORT void fill_bytes(uint8_t *p, uint32_t seed) { for (unsigned i = 0; i < 24; ++i) p[i] = (uint8_t)(seed >> (i & 7)); }

// A stack guard: read through the thread pointer, checked, and a call that does not return.
EXPORT uint32_t guarded_buffer(uint32_t a) {
    uint8_t bytes[24];
    fill_bytes(bytes, a);
    return bytes[a % 24];
}
// The abort is the last instruction, so the next function follows it directly.
EXPORT uint32_t checked_divide(uint32_t a, uint32_t b) {
    if (b == 0) abort();
    return a / b;
}
// A function without a normal exit, and a caller whose code ends at the call.
EXPORT __attribute__((noreturn)) void always_aborts(uint32_t code) { shared_counter = code; abort(); }
EXPORT uint32_t calls_aborting(uint32_t a) {
    if (a > 100) always_aborts(a);
    return a + 1;
}
// Position-independent access through the GOT and relative to the instruction.
EXPORT uint32_t globals(uint32_t a) { shared_counter += a; return private_table[a & 3] += shared_counter; }
// A transfer after the frame is gone, and one behind a condition.
EXPORT uint32_t tail_after_frame(uint32_t a, uint32_t b) { return callee_two(callee_two(a, b) + 1, b); }

// The target of this call takes ever new values. Nothing says what it is, but the text around it is whole.
#define MIX(n) x = (x * y) ^ (z + n); y -= x >> n; z = z * (2 * n + 1) + (x & y)
EXPORT uint32_t mixed_target(uint32_t a, uint32_t rounds) {
    uintptr_t x = 1000, y = 77, z = 5;
    while (rounds--) {
        MIX(3); MIX(5); MIX(7); MIX(9); MIX(11); MIX(4); MIX(6); MIX(8); MIX(10); MIX(12);
        a += ((uint32_t (*)(uint32_t))(x + y * z))(rounds);
    }
    return a;
}

// Labels taken by address land in relocations. They are not functions.
EXPORT uint32_t threaded(const uint8_t *code, uint32_t a) {
    static const void *const labels[] = {&&stop, &&add, &&shift, &&flip};
    goto *labels[*code++ & 3];
add:   a += 5;  goto *labels[*code++ & 3];
shift: a <<= 1; goto *labels[*code++ & 3];
flip:  a ^= 77; goto *labels[*code++ & 3];
stop:  return a;
}

#if defined(__i386__)
// A callee that takes its arguments off the stack itself, and one that ends with a jump to it.
#define REMOVES __attribute__((stdcall, noinline, visibility("default")))
REMOVES uint32_t removes_two(uint32_t a, uint32_t b) { return a * 5 ^ b; }
REMOVES uint32_t removes_by_jump(uint32_t a, uint32_t b) __asm__("removes_by_jump");
EXPORT uint32_t around_removed(uint32_t a, uint32_t b) {
    volatile uint32_t kept = a + b;
    uint32_t first = removes_two(a, 3);
    kept += removes_by_jump(first, b);
    return kept - first;
}
#endif

// On x86-64 a compare and exchange clears the upper half of rax or leaves it alone. Nothing here reads it.
#if defined(__x86_64__)
#define TRY(p, old, new) __atomic_compare_exchange_n(p, old, new, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)
EXPORT uint32_t exchange_larger(uint32_t *p, uint32_t n) {
    uint32_t old = __atomic_load_n(p, __ATOMIC_RELAXED);
    while (old < n && !TRY(p, &old, n)) {}
    return old;
}
EXPORT uint32_t exchange_often(uint32_t *p, uint32_t old, uint32_t count) {  // Nobody asks whether it was equal.
    for (; count != 0; --count) TRY(p, &old, count);
    return old;
}
EXPORT uint32_t exchange_after_call(uint32_t *p, uint32_t n) {  // The callee may leave anything in the upper half.
    uint32_t old = callee_two(n, n);
    while (!TRY(p, &old, old + n)) {}
    return n;
}
#endif

#if defined(__aarch64__)
#define FUNCTION(name, body) __asm__(".text\n.p2align 2\n.globl " name "\n.type " name ", %function\n" name ":\n" body ".size " name ", .-" name "\n")
FUNCTION("tail_condition", "cmp w0, w1\nb.lo callee_near\nmov w0, w1\nret\n");
FUNCTION("frame_still_open", "sub sp, sp, #16\nstr x0, [sp]\nb callee_near\n");
FUNCTION("link_replaced", "adr x30, 1f\nb callee_near\n1: add w0, w0, #1\nret\n");
FUNCTION("callee_near", "add w0, w0, w1\nret\n");
#elif defined(__arm__)
#if defined(__thumb__)
#define FUNCTION(name, body) __asm__(".text\n.p2align 1\n.globl " name "\n.type " name ", %function\n.thumb_func\n" name ":\n" body ".size " name ", .-" name "\n")
#else
#define FUNCTION(name, body) __asm__(".text\n.p2align 2\n.globl " name "\n.type " name ", %function\n" name ":\n" body ".size " name ", .-" name "\n")
#endif
FUNCTION("tail_condition", "cmp r0, r1\nblo callee_near\nmov r0, r1\nbx lr\n");
FUNCTION("frame_still_open", "sub sp, sp, #8\nstr r0, [sp]\nb callee_near\n");
FUNCTION("link_replaced", "mov lr, r1\nb callee_near\n");
FUNCTION("callee_near", "add r0, r0, r1\nbx lr\n");
#elif defined(__riscv)
#define FUNCTION(name, body) __asm__(".text\n.p2align 1\n.globl " name "\n.type " name ", @function\n" name ":\n" body ".size " name ", .-" name "\n")
FUNCTION("tail_condition", "bltu a0, a1, callee_near\nmv a0, a1\nret\n");
FUNCTION("frame_still_open", "addi sp, sp, -16\nsw a0, 0(sp)\nj callee_near\n");
FUNCTION("link_replaced", "mv ra, a1\nj callee_near\n");
FUNCTION("callee_near", "add a0, a0, a1\nret\n");
#elif defined(__i386__)
#define FUNCTION(name, body) __asm__(".text\n.globl " name "\n.type " name ", @function\n" name ":\n" body ".size " name ", .-" name "\n")
FUNCTION("tail_condition", "movl 4(%esp), %eax\ncmpl 8(%esp), %eax\njb callee_near\nmovl 8(%esp), %eax\nret\n");
FUNCTION("removes_by_jump", "addl $1, 4(%esp)\njmp removes_two\n");
FUNCTION("frame_still_open", "pushl %ebx\njmp callee_near\n");
FUNCTION("link_replaced", "subl $4, %esp\njmp callee_near\n");
FUNCTION("callee_near", "movl 4(%esp), %eax\naddl 8(%esp), %eax\nret\n");
#else
#define FUNCTION(name, body) __asm__(".text\n.globl " name "\n.type " name ", @function\n" name ":\n" body ".size " name ", .-" name "\n")
FUNCTION("tail_condition", "movl %edi, %eax\ncmpl %esi, %edi\njb callee_near\nmovl %esi, %eax\nret\n");
FUNCTION("frame_still_open", "pushq %rdi\njmp callee_near\n");
FUNCTION("link_replaced", "subq $8, %rsp\njmp callee_near\n");
FUNCTION("callee_near", "leal (%rdi,%rsi), %eax\nret\n");
#endif
