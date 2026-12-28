    .text
    .p2align 2
    .global read_temperature
    .type read_temperature, %function

// int read_temperature(const signed char *sensor)
read_temperature:
    ldrsb   w0, [x0]
    ret
    .size read_temperature, .-read_temperature
