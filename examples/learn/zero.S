    .text
    .p2align 2
    .global delivery_fee
    .type delivery_fee, %function

// unsigned delivery_fee(unsigned items)
delivery_fee:
    cbz     w0, .Lempty
    mov     w0, #4
    ret
.Lempty:
    mov     w0, #0
    ret
    .size delivery_fee, .-delivery_fee
