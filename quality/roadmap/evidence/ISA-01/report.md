# ISA-01 — instruction-family inventory for the seven modes

Outcome: `quality/isa-inventory.json` lists every instruction family that the compiler corpus uses in the
seven modes. It is measured, not written by hand, and `isa_inventory` fails when a measurement gets worse.

Six separate stages per family: decoded, lifted, understood by the optimizer, run by the interpreter,
accepted by the assembler, and **verified**. Verified means the instruction ran in a function whose lifted
result equals the native result of the same source (`machine_execution`).

| Mode | Lifted / used mnemonics |
| --- | --- |
| AArch64 | 171 / 171 |
| x86-64 | 175 / 175 |
| x86-32 | 170 / 174 (x87 missing) |
| ARM | 314 / 324 |
| Thumb | 425 / 435 |
| RISC-V 32 | 100 / 104 |
| RISC-V 64 | 171 / 247 (vector extension missing) |

- Each rule has width, flag and aliasing coverage from the same runs. Where measurement shows nothing, the
  rule names the test that covers it. A named test that does not exist is an error.
- The table names the compiler and options that produced each use.

Checks: `isa_inventory`, `machine_execution`, `tools.tests.test_mint_isa_inventory`.
Full suites: `ctest-corpus.log`, `ctest-sanitizers.log`.

Limits: "used" means used by Clang (NDK 28.2) on this corpus. No GCC or MSVC. Reviewed only by the author.
