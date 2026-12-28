    .text
    .p2align 2
    .global award_tier
    .type award_tier, %function

// unsigned award_tier(unsigned points)
award_tier:
    cmp     w0, #4
    b.lo    .Lbronze
    cmp     w0, #9
    b.lo    .Lsilver
    mov     w0, #3
    ret
.Lbronze:
    mov     w0, #1
    ret
.Lsilver:
    mov     w0, #2
    ret
    .size award_tier, .-award_tier
