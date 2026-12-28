    .text
    .p2align 2
    .global tile_area
    .type tile_area, %function

// unsigned tile_area(const struct Tile *tile)
// Tile holds two unsigned 16-bit fields, width followed by height.
tile_area:
    ldrh    w1, [x0]
    ldrh    w2, [x0, #2]
    mul     w0, w1, w2
    ret
    .size tile_area, .-tile_area
