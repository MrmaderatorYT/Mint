    .text
    .p2align 2
    .global count_pairs
    .type count_pairs, %function

// unsigned count_pairs(void)
count_pairs:
    mov     w0, #0
    mov     w1, #8
.Lpair:
    add     w0, w0, #1
    subs    w1, w1, #2
    b.ne    .Lpair
    ret
    .size count_pairs, .-count_pairs
