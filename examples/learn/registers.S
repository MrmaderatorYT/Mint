    .text
    .p2align 2
    .global bonus_total
    .type bonus_total, %function

// unsigned bonus_total(unsigned score)
bonus_total:
    mov     w1, w0
    add     w2, w1, #2
    add     w0, w2, w1
    ret
    .size bonus_total, .-bonus_total
