/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned order_kg[] = {8, 1, 6, 4, 5, 9};
static volatile unsigned boxes;

/* Pack in arrival order. A zero result also signals an oversized item. */
unsigned pack_order(volatile unsigned *weights, unsigned items) {
    unsigned remaining = 0, count = 0;
    for (unsigned index = 0; index < items; ++index) {
        unsigned kg = weights[index];
        if (kg > 10)
            return 0;
        if (kg > remaining) {
            ++count;
            remaining = 10;
        }
        remaining -= kg;
    }
    return count;
}

int main(void) {
    boxes = pack_order(order_kg, sizeof order_kg / sizeof *order_kg);
    return boxes != 4;
}
