/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned line[] = {'A', ' ', ' ', 'b', 'e', '\t', 'C', '\n'};
static volatile unsigned total_words;

unsigned count_words(volatile unsigned *text, unsigned size) {
    unsigned words = 0, inside = 0;
    for (unsigned i = 0; i < size; ++i) {
        unsigned c = text[i];
        if (c == ' ' || c == '\t' || c == '\n') {
            inside = 0;
        } else if (!inside) {
            ++words;
            inside = 1;
        }
    }
    return words;
}

int main(void) {
    total_words = count_words(line, sizeof line / sizeof *line);
    return total_words != 3;
}
