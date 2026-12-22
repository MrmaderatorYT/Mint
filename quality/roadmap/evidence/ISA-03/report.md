# ISA-03 — floating-point and vector semantics

Outcome: the common scalar and vector families produce the source result, or stay an explicit operation.

- **Against the source.** `machine_execution` runs lifted code of the integer and floating fixtures in eight
  modes and compares it with the native result: no different value. `semantic_differential_fp` compares
  recovered C with its source: 480 of 480 equal on AArch64 and x86-64.
- **Edges.** NaN, signed zero, infinities, ties, narrowing, lane inserts, permutations and conversions:
  `floating_atomic_semantics` (15 690 checks), `arm_neon_semantics` (403 198), `arm_vfp_semantics` (3 749),
  `native_isa` (6 815).
- **Rounding.** `kFloatRound` carries five modes. RISC-V static rounding modes use it for float to integer.
- **Flags.** `fcmp`, `ucomis*`, `vcmp` and the packed comparisons set exact flags or masks.
- **Environment.** FPCR, FPSR, MXCSR, the x87 control word, FPSCR and `fcsr` accesses stay explicit
  operations. A write to one of them ends the default-environment assumption of the interpreter.

Defects fixed: big-endian `ld1`/`st1` element order, `vld1` to all lanes, a guarded VFP load that ran
without its condition, `movsd` classified as a string operation in the inventory.

Limits: exception flags are not reproduced; code that reads them gets an unknown value. x87 arithmetic, the
RISC-V vector extension and ARM half/fixed conversions stay intrinsics. NaN payloads are not compared.
