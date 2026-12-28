    .text
    .p2align 2
    .global starting_lives
    .type starting_lives, %function

// unsigned starting_lives(void)
starting_lives:
    mov     w0, #3
    ret
    .size starting_lives, .-starting_lives
