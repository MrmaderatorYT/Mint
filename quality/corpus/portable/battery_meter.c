/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned voltage_mv[] = {3310, 3450, 3620, 3740, 3900, 4100};
static volatile unsigned bars;

/* The number of thresholds at or below the measured voltage. */
unsigned level(volatile unsigned *thresholds, unsigned millivolts) {
    unsigned low = 0, high = 6;
    while (low < high) {
        unsigned mid = low + ((high - low) >> 1);
        if (thresholds[mid] <= millivolts)
            low = mid + 1;
        else
            high = mid;
    }
    return low;
}

int main(void) {
    bars = level(voltage_mv, 3740);
    return bars != 4;
}
