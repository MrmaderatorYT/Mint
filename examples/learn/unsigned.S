    .text
    .p2align 2
    .global parcel_rate
    .type parcel_rate, %function

// unsigned parcel_rate(unsigned weight)
parcel_rate:
    cmp     w0, #6
    b.hi    .Lheavy
    mov     w0, #1
    ret
.Lheavy:
    mov     w0, #2
    ret
    .size parcel_rate, .-parcel_rate
