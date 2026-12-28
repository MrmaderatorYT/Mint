/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned booked[] = {0x3b, 0xff, 0x80};
static volatile unsigned vacancies;

/* Each row has eight seats, one occupied seat per set bit. */
unsigned available(volatile unsigned *rows, unsigned count) {
    unsigned seats = count * 8;
    for (unsigned row = 0; row < count; ++row) {
        unsigned mask = rows[row] & 255;
        while (mask) {
            mask &= mask - 1;
            --seats;
        }
    }
    return seats;
}

int main(void) {
    vacancies = available(booked, sizeof booked / sizeof *booked);
    return vacancies != 10;
}
