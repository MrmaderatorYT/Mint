    .text
    .p2align 2
    .global read_red
    .type read_red, %function

// unsigned read_red(const unsigned char rgb[3])
read_red:
    ldrb    w0, [x0]
    ret
    .size read_red, .-read_red
