// The stack check of the Windows runtime. It stands between the instruction that sets the result and the return,
// touches no other register than the one with its argument, and ends the process when the frame was overwritten.
// No function is declared or named for the engine. function_results_test.py knows the results and compares them.
typedef __UINTPTR_TYPE__ word;
#ifdef _WIN32
#define EXPORT __declspec(dllexport) __attribute__((noinline))
#else
#define EXPORT __attribute__((noinline))
#endif

EXPORT word work(word v) { return v * 3 + 1; }
EXPORT void clear(word* p) { p[0] = 0; p[1] = 1; }
EXPORT void spread(char* p, word n) { for (word i = 0; i < n; ++i) p[i] = (char)(i * 7 + n); }
EXPORT word total(const char* p, word n) { word s = 0; for (word i = 0; i < n; ++i) s += (unsigned char)p[i]; return s; }

// Clang sets the result behind the check, and keeps it in a register the convention preserves until then.
EXPORT word guarded_value(word n) { char b[64]; spread(b, n & 63); return total(b, n & 63) + 1; }
EXPORT word guarded_choice(word n) { char b[64]; spread(b, (n & 31) + 9); return b[n & 7] == 23 ? 7 : 9; }
EXPORT word* guarded_same(word* p, word n) { char b[64]; spread(b, (n & 31) + 9); p[0] = total(b, 3); return p; }
EXPORT double guarded_real(word n, double v) { char b[64]; spread(b, (n & 31) + 9); return v * b[5]; }
EXPORT void guarded_nothing(word* p, word n) { char b[64]; spread(b, (n & 31) + 9); p[0] = total(b, 4); }

#ifdef _WIN32
__declspec(dllimport) void* __stdcall GetCurrentProcess(void);
__declspec(dllimport) int __stdcall TerminateProcess(void*, unsigned);
int _fltused = 1;
word __security_cookie = 0x2b99;
static word reported;
__attribute__((noinline)) void __report_gsfailure(word cookie) { reported = cookie; TerminateProcess(GetCurrentProcess(), 0xc0000409u); }

// Nothing comes back from the first two.
EXPORT void ends_itself(void) { TerminateProcess(GetCurrentProcess(), 3); }
EXPORT void ends_by_constant(void) { TerminateProcess((void*)-1, 3); }
EXPORT int ends_other(void* process) { return TerminateProcess(process, 3); }

// Microsoft's compiler sets the result in front of the check.
#if defined(__x86_64__)
#define GUARDED(name, body) \
    ".globl " name "\n" name ":\n sub rsp, 0x28\n mov rax, [rip + __security_cookie]\n xor rax, rsp\n mov [rsp + 0x20], rax\n" body \
    " mov rcx, [rsp + 0x20]\n xor rcx, rsp\n call __security_check_cookie\n add rsp, 0x28\n ret\n"
__asm__(".intel_syntax noprefix\n .text\n"
    ".globl __security_check_cookie\n __security_check_cookie:\n cmp rcx, [rip + __security_cookie]\n jne 2f\n rol rcx, 16\n test cx, 0xffff\n jne 1f\n ret\n"
    "1: ror rcx, 16\n 2: jmp __report_gsfailure\n"
    // Touches every page of a large frame. The size in rax is what the caller subtracts afterwards.
    ".globl __chkstk\n __chkstk:\n sub rsp, 0x10\n mov [rsp], r10\n mov [rsp + 8], r11\n xor r11, r11\n lea r10, [rsp + 0x18]\n sub r10, rax\n cmovb r10, r11\n"
    " mov r11, gs:[0x10]\n cmp r10, r11\n jae 2f\n and r10w, 0xf000\n1: lea r11, [r11 - 0x1000]\n mov byte ptr [r11], 0\n cmp r10, r11\n jne 1b\n"
    "2: mov r10, [rsp]\n mov r11, [rsp + 8]\n add rsp, 0x10\n ret\n"
    GUARDED("tail_sum", " lea rax, [rcx + rdx + 3]\n")
    GUARDED("tail_same", " mov [rcx], rdx\n mov rax, rcx\n")
    GUARDED("tail_flag", " xor eax, eax\n cmp rcx, rdx\n setb al\n")
    GUARDED("tail_called", " inc rcx\n call work\n")
    GUARDED("tail_real", " mulsd xmm0, xmm0\n addsd xmm0, xmm0\n")
    GUARDED("tail_nothing", " add rdx, 5\n mov [rcx + 8], rdx\n")
    GUARDED("tail_nothing_called", " call clear\n")
    ".globl tail_large\n tail_large:\n mov eax, 0x2028\n call __chkstk\n sub rsp, rax\n mov rax, [rip + __security_cookie]\n xor rax, rsp\n mov [rsp + 0x2020], rax\n"
    " mov [rsp + 0x20], rcx\n mov [rsp + 0x1800], rdx\n lea rcx, [rsp + 0x30]\n call clear\n mov rax, [rsp + 0x1800]\n sub rax, [rsp + 0x20]\n add rax, [rsp + 0x38]\n"
    " mov rcx, [rsp + 0x2020]\n xor rcx, rsp\n call __security_check_cookie\n add rsp, 0x2028\n ret\n"
    ".att_syntax\n");
#elif defined(__i386__)
#define GUARDED(name, body) \
    ".globl _" name "\n _" name ":\n push ebp\n mov ebp, esp\n sub esp, 8\n mov eax, [___security_cookie]\n xor eax, ebp\n mov [ebp - 4], eax\n" body \
    " mov ecx, [ebp - 4]\n xor ecx, ebp\n call @__security_check_cookie@4\n mov esp, ebp\n pop ebp\n ret\n"
__asm__(".intel_syntax noprefix\n .text\n"
    ".globl @__security_check_cookie@4\n @__security_check_cookie@4:\n cmp ecx, [___security_cookie]\n jne 1f\n ret\n1: push ecx\n call ___report_gsfailure\n"
    GUARDED("tail_sum", " mov eax, [ebp + 8]\n mov edx, [ebp + 12]\n lea eax, [eax + edx + 3]\n")
    GUARDED("tail_same", " mov eax, [ebp + 8]\n mov ecx, [ebp + 12]\n mov [eax], ecx\n")
    GUARDED("tail_flag", " mov ecx, [ebp + 8]\n xor eax, eax\n cmp ecx, [ebp + 12]\n setb al\n")
    GUARDED("tail_called", " mov eax, [ebp + 8]\n inc eax\n push eax\n call _work\n add esp, 4\n")
    GUARDED("tail_real", " fld qword ptr [ebp + 8]\n fmul st(0), st(0)\n fadd st(0), st(0)\n")
    GUARDED("tail_nothing", " mov ecx, [ebp + 8]\n mov edx, [ebp + 12]\n add edx, 5\n mov [ecx + 4], edx\n")
    GUARDED("tail_nothing_called", " push dword ptr [ebp + 8]\n call _clear\n add esp, 4\n")
    ".att_syntax\n");
#elif defined(__aarch64__)
__asm__(".text\n .globl __security_check_cookie\n __security_check_cookie:\n adrp x8, __security_cookie\n ldr x8, [x8, :lo12:__security_cookie]\n cmp x0, x8\n b.ne 1f\n ret\n1: b __report_gsfailure\n");
#endif
#else  // The same functions for the comparison.
word tail_sum(word a, word b) { return a + b + 3; }
word* tail_same(word* p, word v) { p[0] = v; return p; }
word tail_flag(word a, word b) { return a < b; }
word tail_called(word v) { return work(v + 1); }
double tail_real(double v) { return v * v + v * v; }
void tail_nothing(word* p, word v) { p[1] = v + 5; }
void tail_nothing_called(word* p) { clear(p); }
word tail_large(word a, word b) { return b - a + 1; }
#endif
