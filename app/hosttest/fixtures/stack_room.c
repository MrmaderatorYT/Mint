// Functions with room on the stack that a helper of the compiler makes (BLK-54). On 32-bit Windows it lowers the stack
// pointer of its caller by the number in eax and touches every page on the way. stack_room_test.py builds this for
// 32-bit Windows, and with HOST for the computer that runs the test. There it gives the expected results.
typedef unsigned u32;
typedef unsigned char u8;
#ifdef HOST
#define EXPORT __attribute__((noinline))
#else
#define EXPORT __declspec(dllexport) __attribute__((noinline))
#endif

EXPORT u32 fill(u8 *room, u32 size, u32 value) {
    u32 sum = 0;
    for (u32 n = 0; n < size; ++n) { room[n] = (u8)(value + n * 7); sum += room[n] * (n | 1); }
    return sum;
}
EXPORT u32 large(u32 a, u32 b) { u8 room[8192]; u32 sum = fill(room, sizeof room, a); return room[b & 8191] + sum + b; }
EXPORT u32 by_size(u32 a, u32 b) { u32 size = (a & 0xfff) + 8; u8 *room = __builtin_alloca(size); u32 sum = fill(room, size, b); return room[b & 7] + sum + a; }
EXPORT u32 large_and_by_size(u32 a, u32 b) {
    u8 first[5000], *second = __builtin_alloca((b & 255) + 16);
    u32 sum = fill(first, sizeof first, b);
    sum = sum * 3 + fill(second, (b & 255) + 16, a);
    return first[a & 4095] * 5 + second[b & 15] + sum;
}
EXPORT u32 sometimes(u32 a, u32 b) {
    if ((a & 1) == 0) return a + b;
    u8 *room = __builtin_alloca((b & 0x7f) + 1);
    return fill(room, (b & 0x7f) + 1, a) + room[0] + b;
}

#ifndef HOST
// Every `uses_` function puts a number into the lowest word of the room and returns its place. `room` stands for what
// the caller itself does behind the call.
#define USES(helper, room) ".globl _uses_" #helper "\n_uses_" #helper ":\n push ebp\n mov ebp, esp\n mov eax, [ebp + 8]\n call _" #helper "\n" room \
    " mov dword ptr [esp], 7\n mov eax, esp\n mov esp, ebp\n pop ebp\n ret\n"
#define HELPER(name) ".p2align 4\n.globl _" #name "\n_" #name ":\n"
__asm__(".intel_syntax noprefix\n.text\n"
#ifndef IMPORTED
        // Goes down a page at a time and then exchanges the stack pointers.
        HELPER(_chkstk) " push edx\n lea edx, [esp + 4]\n1: cmp eax, 0x1000\n jbe 2f\n sub edx, 0x1000\n test [edx], edx\n sub eax, 0x1000\n jmp 1b\n"
        "2: sub edx, eax\n mov eax, edx\n pop edx\n xchg eax, esp\n mov eax, [eax]\n mov [esp], eax\n ret\n"
        // These round the new place. They make the number larger and leave the rest to the one above.
        HELPER(_alloca_probe_16) " push ecx\n lea ecx, [esp + 8]\n sub ecx, eax\n and ecx, 15\n add eax, ecx\n pop ecx\n jmp __chkstk\n"
        HELPER(_alloca_probe_8) " push ecx\n lea ecx, [esp + 8]\n sub ecx, eax\n and ecx, 7\n add eax, ecx\n pop ecx\n jmp __chkstk\n"
#endif
        // Copies the new stack pointer, and pushes the return address again.
        HELPER(copies) " push ecx\n lea ecx, [esp + 8]\n1: cmp eax, 0x1000\n jb 2f\n sub ecx, 0x1000\n or dword ptr [ecx], 0\n sub eax, 0x1000\n jmp 1b\n"
        "2: sub ecx, eax\n mov eax, esp\n mov esp, ecx\n mov ecx, [eax]\n push dword ptr [eax + 4]\n ret\n"
        // Touches the pages only. The caller lowers its stack pointer itself.
        HELPER(touches) " push eax\n push ecx\n lea ecx, [esp + 12]\n1: cmp eax, 0x1000\n jb 2f\n sub ecx, 0x1000\n or dword ptr [ecx], 0\n sub eax, 0x1000\n jmp 1b\n"
        "2: pop ecx\n pop eax\n ret\n"
        // Has a frame of its own that is rounded, and gives everything back.
        HELPER(own_frame) " push ebx\n mov ebx, esp\n and esp, -64\n sub esp, 64\n mov [esp], eax\n mov eax, [esp]\n mov esp, ebx\n pop ebx\n ret\n"
        ".p2align 4\n"
        USES(_chkstk, "") USES(_alloca_probe_16, "") USES(_alloca_probe_8, "") USES(copies, "") USES(touches, " sub esp, eax\n") USES(own_frame, " sub esp, eax\n")
        ".att_syntax\n");
#endif
