// The linker moves the load of `rate`, because its `adrp` lies in the last words of a page and a store is in between
// (option --fix-cortex-a53-843419). 0.9 took the moved load for a function of its own and ended `billed` at the jump.
    .text
    .globl billed
    .type billed, %function
billed:
    stp x29, x30, [sp, #-32]!
    stp x19, x20, [sp, #16]
    mov x19, x0
    ldr x0, [x1]
    bl word
    mul x20, x0, x19
    adrp x8, rate
    str x20, [x1, #8]
    ldr x8, [x8, :lo12:rate]
    madd x0, x8, x20, x19
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #32
    ret
    .size billed, . - billed

    .globl word
    .type word, %function
word:
    eor x9, x0, x0, lsr #7
    and x0, x9, #0xffff
    ret
    .size word, . - word

    .data
    .p2align 3
rate: .quad 7
