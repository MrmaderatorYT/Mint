    .text
    .p2align 2
    .global smaller_count
    .type smaller_count, %function

// unsigned smaller_count(unsigned stock, unsigned requested)
smaller_count:
    cmp     w0, w1
    csel    w0, w0, w1, lo
    ret
    .size smaller_count, .-smaller_count
