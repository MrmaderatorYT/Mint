    .text
    .p2align 2
    .global invoice_total
    .type invoice_total, %function

// unsigned invoice_total(unsigned quantity, unsigned price)
// Add 3 for delivery when the subtotal is below 20.
invoice_total:
    stp     x29, x30, [sp, #-16]!
    bl      subtotal
    cmp     w0, #20
    b.hs    .Ldone
    add     w0, w0, #3
.Ldone:
    ldp     x29, x30, [sp], #16
    ret
    .size invoice_total, .-invoice_total

    .type subtotal, %function
subtotal:
    mul     w0, w0, w1
    ret
    .size subtotal, .-subtotal
