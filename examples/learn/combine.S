    .text
    .p2align 2
    .global perimeter
    .type perimeter, %function

// unsigned perimeter(unsigned width, unsigned height)
perimeter:
    add     w2, w0, w1
    lsl     w0, w2, #1
    ret
    .size perimeter, .-perimeter
