    .text
    .p2align 2
    .global sum_terms
    .type sum_terms, %function

// unsigned sum_terms(void)
sum_terms:
    mov     w0, #0
    mov     w1, #4
.Lnext:
    add     w0, w0, w1
    subs    w1, w1, #1
    b.ne    .Lnext
    ret
    .size sum_terms, .-sum_terms
