/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned pixels[] = {0xffffff, 0xff0000, 0x808080, 0x0000ff};
static volatile unsigned lightest;

/* Select the earliest brightest RGB palette entry using integer luma weights. */
unsigned brightest(volatile unsigned *rgb, unsigned size) {
    unsigned index = 0, best = 0;
    for (unsigned i = 0; i < size; ++i) {
        unsigned p = rgb[i];
        unsigned luma = 77 * ((p >> 16) & 255) + 150 * ((p >> 8) & 255) + 29 * (p & 255);
        if (luma > best) {
            best = luma;
            index = i;
        }
    }
    return index;
}

int main(void) {
    lightest = brightest(pixels, sizeof pixels / sizeof *pixels);
    return lightest != 0;
}
