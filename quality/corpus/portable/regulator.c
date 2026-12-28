/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned temperature[] = {19, 15, 17, 23, 22, 16, 18};
static volatile unsigned heating_ticks;

/* Heater switches on at 16 and off at 22. Between thresholds it retains state. */
unsigned duty_time(volatile unsigned *degrees, unsigned ticks) {
    unsigned enabled = 0, duration = 0;
    while (ticks--) {
        unsigned next = *degrees++;
        if (next <= 16)
            enabled = 1;
        if (next >= 22)
            enabled = 0;
        duration += enabled;
    }
    return duration;
}

int main(void) {
    heating_ticks = duty_time(temperature, sizeof temperature / sizeof *temperature);
    return heating_ticks != 4;
}
