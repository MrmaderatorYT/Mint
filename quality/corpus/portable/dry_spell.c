/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned rainfall_mm[] = {1, 0, 0, 2, 0, 0, 0, 0, 3, 0};
static volatile unsigned dry_days;

unsigned longest_drought(volatile unsigned *rain, unsigned days) {
    unsigned run = 0, record = 0;
    for (unsigned day = 0; day < days; ++day) {
        run = rain[day] ? 0 : run + 1;
        if (run > record)
            record = run;
    }
    return record;
}

int main(void) {
    dry_days = longest_drought(rainfall_mm, sizeof rainfall_mm / sizeof *rainfall_mm);
    return dry_days != 4;
}
