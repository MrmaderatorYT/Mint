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
#else
FUNCTION(through_thunk) { return n == 0 ? x + 1 : n == 1 ? x - 7 : n == 2 ? x ^ 9 : n == 3 ? ~x : 0; }
FUNCTION(two_level) { return n == 0 || n == 6 ? x + 1 : n == 2 || n == 8 ? x - 7 : n == 5 || n == 9 ? x ^ 9 : 0; }
#endif
