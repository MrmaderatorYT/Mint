    .text
    .p2align 2
    .global third_sample
    .type third_sample, %function

// unsigned third_sample(const unsigned samples[3])
third_sample:
    ldr     w0, [x0, #8]
    ret
    .size third_sample, .-third_sample
