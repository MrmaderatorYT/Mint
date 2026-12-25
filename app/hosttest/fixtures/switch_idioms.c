// Jump tables in the shapes compilers give them. Every function takes the selector, a value and a buffer,
// so the host build of this file states the result that the lifted code has to reproduce.
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned u32; typedef unsigned long long u64;
#define EXPORT __attribute__((visibility("default"), noinline))
#define ALL(k) \
    case (k) + 0: return x * 3 + 1;  case (k) + 1: return x ^ 77;     case (k) + 2: return x - 9;        case (k) + 3: return x << 2; \
    case (k) + 4: return x | 5;      case (k) + 5: return x / 3;      case (k) + 6: return x * x;        case (k) + 7: return ~x; \
    case (k) + 8: return x % 11;     case (k) + 9: return 1000 - x;   case (k) + 10: return (x >> 3) + 7; case (k) + 11: return x & 0x55; \
    case (k) + 12: return x * 19;    case (k) + 13: return (x ^ 6) + 8; case (k) + 14: return x + 4321;  case (k) + 15: return x * 5 - 2;
#define FUNCTION(name) EXPORT int name(u32 n, int x, const int *p)

FUNCTION(dense) { switch (n) { ALL(0) } return -1; }
FUNCTION(shifted) { switch (n) { ALL(100) } return -1; }
FUNCTION(negative) { switch ((int)n) { ALL(-4) } return -1; }
FUNCTION(narrow8) { switch ((u8)n) { ALL(32) } return -1; }
FUNCTION(narrow16) { switch ((u16)n) { ALL(1000) } return -1; }
FUNCTION(masked) { switch (n & 15) { ALL(0) } return -1; }
FUNCTION(top_bits) { switch (n >> 28) { ALL(0) } return -1; }
FUNCTION(in_memory) { switch (p[2]) { ALL(0) } return -1; }
FUNCTION(large) { switch (n) { ALL(0) ALL(16) ALL(32) ALL(48) } return -1; }
FUNCTION(unreachable_default) { switch (n) { ALL(0) default: __builtin_unreachable(); } }
EXPORT int wide(u64 n, int x, const int *p) { switch (n) { ALL(0) } return -1; }
FUNCTION(duplicates) {
    switch (n) {
        case 0: case 3: case 5: case 14: return x + 1;  case 1: case 4: return x * 7;  case 2: case 6: return x - 3;
        case 7: return x ^ 9;  case 8: return x / 5;  case 9: return x | 64;  case 10: return x & 12;
        case 11: case 13: return x * 11;  case 12: return x << 3;  case 15: return 7 - x;
    }
    return 0;
}
FUNCTION(holes) {
    switch (n) {
        case 0: return x + 1;  case 2: return x * 7;  case 3: return x - 3;  case 6: return x ^ 9;  case 7: return x / 5;
        case 9: return x | 64;  case 12: return x & 12;  case 14: return x << 4;  case 15: return x * 11;  case 17: return 7 - x;
        case 10: return x - 1;  case 18: return x % 9;  case 19: return x ^ 1023;
    }
    return 0;
}
// The values in between cannot occur. Their entries lead to an empty place: the end of the function or the constants there.
static volatile int marker;
FUNCTION(unreachable_gaps) {
    switch (n) {
        case 0: return x + 1;  case 2: return x * 7;  case 3: return x - 3;  case 6: return x ^ 9;  case 7: return x / 5;
        case 9: marker = x; return x | 64;  case 12: return x & 12;  case 14: return x << 4;  case 15: return x * 11;
        case 10: return x - 1;  case 17: return 7 - x;  case 18: return x % 9;  case 19: return x ^ 1023;
        default: __builtin_unreachable();
    }
}
FUNCTION(fall_through) {
    switch (n) {
        case 0: x += 3;  case 1: x *= 5;  case 2: x ^= 9; break;
        case 3: x -= 4;  case 4: x /= 3; break;
        case 5: x |= 64;  case 6: x &= 1023;  case 7: x <<= 1;  case 8: x += p[3]; break;
        case 9: x ^= 5;  case 10: x *= 9; break;
        case 11: x = -x; break;
        case 12: x += 100;  case 13: x ^= 31;  case 14: x -= 1;  case 15: x *= 3;
    }
    return x;
}
FUNCTION(in_loop) {
    int s = x;
    for (u32 i = 0; i < 8; ++i)
        switch ((u32)p[i]) {
            case 0: s += 1; break;  case 1: s *= 3; break;  case 2: s -= 7; break;  case 3: s ^= p[i & 3]; break;
            case 4: if (s < 0) return s; break;  case 5: s <<= 1; continue;  case 6: s /= 3; break;  case 7: return s;
            case 8: s += n; break;  case 9: s ^= 0x55; break;  case 10: s -= 100; break;  case 11: s |= 9; break;
            case 12: s &= 0xffff; break;  case 13: s *= 7; break;  case 14: s = ~s; break;  case 15: s += 77; break;
        }
    return s;
}
FUNCTION(guarded_twice) {
    if ((int)n > 15 || (int)n < 0) return x * 100;
    switch (n) { ALL(0) }
    return 0;
}
FUNCTION(two_tables) {
    switch (n & 31) {
        case 0: return x + 1;  case 1: switch (p[1]) { ALL(0) } return 5;  case 2: return x - 3;  case 3: return x ^ 9;
        case 4: return x / 5;  case 5: return x | 64;  case 6: return x * 3;  case 7: return x & 7;  case 8: return x % 5;
        case 9: return x << 5;  case 10: return x >> 1;  case 11: return x ^ 1;  case 12: return x + 12;  case 13: return x * 13;
        case 14: return x - 14;  case 15: return x | 15;
    }
    return 0;
}

// Computed gotos. Only the data says that every index is below the number of labels.
static const u8 programs[4][8] = {{0, 1, 2, 3, 4}, {1, 1, 0, 2, 3, 0, 4}, {2, 0, 0, 3, 1, 4}, {3, 2, 1, 4}}, choice[8] = {2, 0, 1, 1, 0, 2, 1, 0};
#define HANDLERS(NEXT) NEXT; add: x += 7; NEXT; mul: x *= 5; NEXT; mix: x ^= 60; NEXT; neg: x = 3 - x; NEXT; end: return x;
#define LABELS &&add, &&mul, &&mix, &&neg, &&end
FUNCTION(threaded) {
    static const void *const labels[] = {LABELS};
    const u8 *at = programs[n & 3];
    HANDLERS(goto *labels[*at++])
}
FUNCTION(threaded_with_test) {
    static const void *const labels[] = {LABELS};
    const u8 *at = programs[n & 3];
    HANDLERS(if (*at > 4) return -5; goto *labels[*at++])
}
// The table has a label for every byte, so nothing has to test the index.
FUNCTION(threaded_by_byte) {
    static const void *const labels[256] = {LABELS, [5 ... 255] = &&other};
    const u8 *at = programs[n & 3];
    HANDLERS(goto *labels[*at++])
other: return -6;
}
FUNCTION(two_label_tables) {
    static const void *const even[] = {&&a, &&b, &&c}, *const odd[] = {&&d, &&e, &&f};
    goto *(n & 1 ? odd : even)[choice[n >> 1 & 7]];
a: return x + 1; b: return x * 3; c: return x - 9; d: return x ^ 17; e: return ~x; f: return x | 5;
}
// The targets of this jump are functions.
#ifdef _WIN32
#define HANDLER __declspec(dllexport) __attribute__((noinline))
#else
#define HANDLER static __attribute__((noinline))
#endif
HANDLER int first_handler(int x) { return x + 5; }
HANDLER int second_handler(int x) { return x * 9; }
HANDLER int third_handler(int x) { return x ^ 21; }
static int (*const handlers[])(int) = {first_handler, second_handler, third_handler};
FUNCTION(through_handlers) { return handlers[choice[n & 7]](x); }
// What the table needs waits in the frame or in a kept register while another function runs. The second one also
// changes a variable of its caller. It shares the frame with the address of the tables on 32-bit x86.
static __attribute__((noinline, optnone)) void note(int x) { marker = x; }
static __attribute__((noinline, optnone)) void change(int *at) { marker = *at; *at += 3; }
FUNCTION(behind_call) { note(x); switch (n) { ALL(0) } return -1; }
FUNCTION(behind_shown) {
    int shown = x;
    const int a = p[0], b = p[1], c = p[2], d = p[3];
    change(&shown);
    x = shown + a * 3 - b + (c ^ d);
    switch (n) { ALL(0) }
    return x;
}
// On 32-bit x86 a callee can take its arguments off the stack, and it can get them in registers.
#if defined(__i386__) && !defined(HOST)
#define TAKES __attribute__((stdcall))
#define FAST __attribute__((fastcall))
#else
#define TAKES
#define FAST
#endif
static __attribute__((noinline, optnone)) void TAKES note_both(int x, int y) { marker = x ^ y; }
static __attribute__((noinline, optnone)) void FAST change_index(int *at) { *at = *at * 5 + 1; }
FUNCTION(behind_taken) { note_both(x, 3); switch (n) { ALL(0) } return -1; }
FUNCTION(behind_fast) {
    int index = n & 3;
    change_index(&index);
    switch (index) { ALL(0) }
    return -1;
}

#if defined(__i386__) && defined(__ELF__) && !defined(HOST)
#ifdef __PIC__
// GCC form: the program counter comes from a shared thunk and the table holds GOT offsets.
__asm__(".text\n.type pc_thunk_bx,@function\npc_thunk_bx: movl (%esp),%ebx\n ret\n"
        ".globl through_thunk\n.type through_thunk,@function\nthrough_thunk: pushl %ebx\n call pc_thunk_bx\n addl $_GLOBAL_OFFSET_TABLE_,%ebx\n"
        " movl 8(%esp),%ecx\n movl 12(%esp),%eax\n cmpl $3,%ecx\n ja 5f\n addl 6f@GOTOFF(%ebx,%ecx,4),%ebx\n jmp *%ebx\n"
        "1: addl $1,%eax\n jmp 7f\n2: subl $7,%eax\n jmp 7f\n3: xorl $9,%eax\n jmp 7f\n4: notl %eax\n jmp 7f\n5: xorl %eax,%eax\n7: popl %ebx\n ret\n"
        ".section .rodata\n.p2align 2\n6: .long 1b@GOTOFF, 2b@GOTOFF, 3b@GOTOFF, 4b@GOTOFF\n.text\n");
#else
// MSVC form for sparse cases: a byte table maps the selector to a slot of the address table.
__asm__(".text\n.globl two_level\n.type two_level,@function\ntwo_level: movl 4(%esp),%ecx\n movl 8(%esp),%eax\n cmpl $9,%ecx\n ja 4f\n"
        " movzbl 5f(%ecx),%ecx\n jmp *6f(,%ecx,4)\n1: addl $1,%eax\n ret\n2: subl $7,%eax\n ret\n3: xorl $9,%eax\n ret\n4: xorl %eax,%eax\n ret\n"
        ".section .rodata\n5: .byte 0,3,1,3,3,2,0,3,1,2\n.p2align 2\n6: .long 1b, 2b, 3b, 4b\n.text\n");
#endif
#elif defined(__aarch64__) && defined(__ELF__) && !defined(HOST)
// GCC form: the parameter is not copied, only the table read extends it, and an entry counts instructions.
#define EXTENDED(name, load, extend, entry) \
    __asm__(".text\n.globl " name "\n.type " name ",@function\n" name ": cmp w0,#3\n b.hi 5f\n adrp x2,6f\n add x2,x2,:lo12:6f\n" \
            " " load "\n adr x3,1f\n add x2,x3,w2," extend " #2\n br x2\n" \
            "1: add w0,w1,#1\n ret\n2: sub w0,w1,#7\n ret\n3: eor w0,w1,#6\n ret\n4: mvn w0,w1\n ret\n5: mov w0,#0\n ret\n" \
            ".section .rodata\n.p2align 2\n6: " entry " (1b-1b)/4, (2b-1b)/4, (3b-1b)/4, (4b-1b)/4\n.text\n")
EXTENDED("extended_byte", "ldrb w2,[x2,w0,uxtw]", "sxtb", ".byte");
EXTENDED("extended_half", "ldrh w2,[x2,w0,uxtw #1]", "sxth", ".hword");
EXTENDED("extended_word", "ldr w2,[x2,w0,uxtw #2]", "sxtw", ".word");
#else
FUNCTION(through_thunk) { return n == 0 ? x + 1 : n == 1 ? x - 7 : n == 2 ? x ^ 9 : n == 3 ? ~x : 0; }
FUNCTION(two_level) { return n == 0 || n == 6 ? x + 1 : n == 2 || n == 8 ? x - 7 : n == 5 || n == 9 ? x ^ 9 : 0; }
FUNCTION(extended_byte) { return n == 0 ? x + 1 : n == 1 ? x - 7 : n == 2 ? x ^ 6 : n == 3 ? ~x : 0; }
FUNCTION(extended_half) { return extended_byte(n, x, p); }
FUNCTION(extended_word) { return extended_byte(n, x, p); }
#endif
