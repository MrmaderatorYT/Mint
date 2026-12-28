/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned track_m[] = {101, 130, 113, 113, 122, 80};
static volatile unsigned climbed_m;

unsigned positive_gain(volatile unsigned *elevation, unsigned points) {
    unsigned ascent = 0;
    if (points == 0)
        return 0;
    unsigned last = elevation[0];
    for (unsigned i = 1; i < points; ++i) {
        unsigned next = elevation[i];
        if (next > last)
            ascent += next - last;
        last = next;
    }
    return ascent;
}

int main(void) {
    climbed_m = positive_gain(track_m, sizeof track_m / sizeof *track_m);
    return climbed_m != 38;
}
