    .text
    .p2align 2
    .global blue_channel
    .type blue_channel, %function

// unsigned blue_channel(unsigned rgb)
blue_channel:
    and     w0, w0, #0xff
    ret
    .size blue_channel, .-blue_channel
