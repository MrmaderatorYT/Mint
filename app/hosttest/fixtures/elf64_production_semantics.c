#include <stdint.h>

uint64_t mint_width(uint32_t input, uint32_t other) {
    uint32_t narrow = (uint32_t)(int32_t)(int8_t)(input & UINT32_C(0xff));
    uint32_t sum = narrow + ((input >> 8) & UINT32_C(0xffff)) + other;
    return ((uint64_t)sum << 16) ^ (uint16_t)input;
}

uint64_t mint_logical_shifts(uint32_t input, uint32_t count) {
    uint32_t amount = count & UINT32_C(31);
    return ((uint64_t)(input << amount) << 32) | (input >> amount);
}

uint32_t mint_memory(uint32_t choose, volatile uint32_t *value, uint32_t input) {
    uint32_t selected;
    if (choose == 0) {
        *value = input;
        selected = UINT32_C(6);
    } else {
        selected = *value;
        *value = input ^ UINT32_C(5);
    }
    return selected + *value;
}

// Static analysis fixtures. The second address materialization after the
// unsupported instruction makes the load refer to the same cell independently
// of any register facts discarded at the instruction.
#if defined(__aarch64__)
__asm__(".data\n"
        ".align 2\n"
        "mint_cell: .word 0\n"
        ".text\n"
        ".globl mint_unknown_register\n"
        ".type mint_unknown_register,%function\n"
        "mint_unknown_register:\n"
        "mov w0, #42\n"
        "mrs x0, cntvct_el0\n"
        "ret\n"
        ".size mint_unknown_register, .-mint_unknown_register\n"
        ".globl mint_unknown_memory\n"
        ".type mint_unknown_memory,%function\n"
        "mint_unknown_memory:\n"
        "adr x9, mint_cell\n"
        "mov w10, #53\n"
        "str w10, [x9]\n"
        "mrs x0, cntvct_el0\n"
        "adr x9, mint_cell\n"
        "ldr w0, [x9]\n"
        "ret\n"
        ".size mint_unknown_memory, .-mint_unknown_memory\n"
        ".globl mint_unknown_overwrite\n"
        ".type mint_unknown_overwrite,%function\n"
        "mint_unknown_overwrite:\n"
        "mrs x0, cntvct_el0\n"
        "mov w0, #57\n"
        "ret\n"
        ".size mint_unknown_overwrite, .-mint_unknown_overwrite\n");
#elif defined(__x86_64__)
__asm__(".data\n"
        ".balign 4\n"
        "mint_cell: .long 0\n"
        ".text\n"
        ".globl mint_unknown_register\n"
        ".type mint_unknown_register,@function\n"
        "mint_unknown_register:\n"
        "mov $42, %eax\n"
        "cpuid\n"
        "ret\n"
        ".size mint_unknown_register, .-mint_unknown_register\n"
        ".globl mint_unknown_memory\n"
        ".type mint_unknown_memory,@function\n"
        "mint_unknown_memory:\n"
        "movl $53, mint_cell(%rip)\n"
        "cpuid\n"
        "movl mint_cell(%rip), %eax\n"
        "ret\n"
        ".size mint_unknown_memory, .-mint_unknown_memory\n"
        ".globl mint_unknown_overwrite\n"
        ".type mint_unknown_overwrite,@function\n"
        "mint_unknown_overwrite:\n"
        "cpuid\n"
        "mov $57, %eax\n"
        "ret\n"
        ".size mint_unknown_overwrite, .-mint_unknown_overwrite\n"
        ".globl mint_shift_branch\n"
        ".type mint_shift_branch,@function\n"
        "mint_shift_branch:\n"
        "mov %esi, %ecx\n"
        "cmp $-1, %edi\n"
        "shl %cl, %edi\n"
        "jz 1f\n"
        "mov $11, %eax\n"
        "ret\n"
        "1:\n"
        "mov $22, %eax\n"
        "ret\n"
        ".size mint_shift_branch, .-mint_shift_branch\n"
        ".globl mint_shift_carry\n"
        ".type mint_shift_carry,@function\n"
        "mint_shift_carry:\n"
        "mov %esi, %ecx\n"
        "test %edi, %edi\n"
        "shl %cl, %edi\n"
        "jb 2f\n"
        "mov $11, %eax\n"
        "ret\n"
        "2:\n"
        "mov $22, %eax\n"
        "ret\n"
        ".size mint_shift_carry, .-mint_shift_carry\n"
        // BSF leaves CF undefined.
        ".globl mint_undefined_flag\n"
        ".type mint_undefined_flag,@function\n"
        "mint_undefined_flag:\n"
        "bsf %edi, %ecx\n"
        "jb 2f\n"
        "mov $11, %eax\n"
        "ret\n"
        "2:\n"
        "mov $22, %eax\n"
        "ret\n"
        ".size mint_undefined_flag, .-mint_undefined_flag\n"
        // Return the full EAX value to check that a subregister write also
        // preserves the bits above the operand.
        ".macro narrow_shift name, op, reg\n"
        ".globl \\name\n"
        ".type \\name,@function\n"
        "\\name:\n"
        "mov %edi, %eax\n"
        "mov %esi, %ecx\n"
        "\\op %cl, \\reg\n"
        "ret\n"
        ".size \\name, .-\\name\n"
        ".endm\n"
        "narrow_shift mint_shl8, shlb, %al\n"
        "narrow_shift mint_shr8, shrb, %al\n"
        "narrow_shift mint_sar8, sarb, %al\n"
        "narrow_shift mint_shl16, shlw, %ax\n"
        "narrow_shift mint_shr16, shrw, %ax\n"
        "narrow_shift mint_sar16, sarw, %ax\n"
        ".globl mint_shl8_immediate\n"
        ".type mint_shl8_immediate,@function\n"
        "mint_shl8_immediate:\n"
        "mov $1, %eax\n"
        "shlb $8, %al\n"
        "ret\n"
        ".size mint_shl8_immediate, .-mint_shl8_immediate\n"
        ".globl mint_shl8_branch\n"
        ".type mint_shl8_branch,@function\n"
        "mint_shl8_branch:\n"
        "mov %esi, %ecx\n"
        "cmp $-1, %edi\n"
        "shlb %cl, %dil\n"
        "jnz 3f\n"
        "mov $22, %eax\n"
        "ret\n"
        "3:\n"
        "mov $11, %eax\n"
        "ret\n"
        ".size mint_shl8_branch, .-mint_shl8_branch\n");
#endif
