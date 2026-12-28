/* SPDX-License-Identifier: GPL-3.0-only */
static volatile unsigned formula[] = {'(', 'x', '+', '(', 'y', ')', ')', ')'};
static volatile unsigned error_column;

/* One-based index of the first unmatched close, or size+1 for a missing close. */
unsigned find_error(volatile unsigned *input, unsigned size) {
    unsigned depth = 0;
    for (unsigned col = 0; col < size; ++col) {
        unsigned symbol = input[col];
        if (symbol == '(') {
            ++depth;
        } else if (symbol == ')') {
            if (!depth)
                return col + 1;
            --depth;
        }
    }
    return depth ? size + 1 : 0;
}

int main(void) {
    error_column = find_error(formula, sizeof formula / sizeof *formula);
    return error_column != 8;
}
