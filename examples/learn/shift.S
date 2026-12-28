    .text
    .p2align 2
    .global full_boxes
    .type full_boxes, %function

// unsigned full_boxes(unsigned count)
full_boxes:
    lsr     w0, w0, #2
    ret
    .size full_boxes, .-full_boxes
