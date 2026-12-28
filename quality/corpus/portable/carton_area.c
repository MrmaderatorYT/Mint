/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned dimensions[] = {2, 3, 4, 1, 2, 3};
static volatile unsigned cardboard_cm2;

/* Sum the surface areas of rectangular boxes in a batch. */
unsigned sheet_area(volatile unsigned *sides, unsigned count) {
    unsigned material = 0;
    for (unsigned i = 0; i < count; ++i) {
        unsigned w = sides[0], h = sides[1], d = sides[2];
        material += 2 * (w * h + h * d + d * w);
        sides += 3;
    }
    return material;
}

int main(void) {
    cardboard_cm2 = sheet_area(dimensions, sizeof dimensions / (3 * sizeof *dimensions));
    return cardboard_cm2 != 74;
}
