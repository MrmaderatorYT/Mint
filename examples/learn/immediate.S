    .text
    .p2align 2
    .global spare_seats
    .type spare_seats, %function

// unsigned spare_seats(unsigned occupied)
spare_seats:
    mov     w1, #9
    sub     w1, w1, w0
    add     w0, w1, #2
    ret
    .size spare_seats, .-spare_seats
