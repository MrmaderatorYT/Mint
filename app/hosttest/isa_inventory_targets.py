"""Compiler arguments for the seven execution modes."""

TARGETS = {
    "aarch64": ["--target=aarch64-linux-android28"], "x86_64": ["--target=x86_64-linux-android28"],
    "x86_32": ["--target=i686-linux-android28"], "arm": ["--target=armv7a-linux-androideabi28", "-marm"],
    "thumb": ["--target=armv7a-linux-androideabi28", "-mthumb"], "riscv64": ["--target=riscv64-linux-android35"],
    "riscv32": ["--target=riscv32-unknown-elf", "-march=rv32gc", "-mabi=ilp32d"],
}
