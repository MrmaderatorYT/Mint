    .text
    .p2align 2
    .global record_visit
    .type record_visit, %function

// unsigned record_visit(struct Day *day)
// Day holds two unsigned 32-bit fields, day number followed by visit count.
record_visit:
    ldr     w1, [x0, #4]
    add     w1, w1, #1
    str     w1, [x0, #4]
    ldr     w0, [x0]
    ret
    .size record_visit, .-record_visit
