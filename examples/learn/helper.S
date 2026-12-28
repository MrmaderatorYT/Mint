    .text
    .p2align 2
    .global shelves_needed
    .type shelves_needed, %function

// unsigned shelves_needed(unsigned books), two books per shelf, books < UINT_MAX.
shelves_needed:
    stp     x29, x30, [sp, #-16]!
    add     w0, w0, #1
    bl      count_pairs
    ldp     x29, x30, [sp], #16
    ret
    .size shelves_needed, .-shelves_needed

    .type count_pairs, %function
count_pairs:
    lsr     w0, w0, #1
    ret
    .size count_pairs, .-count_pairs
