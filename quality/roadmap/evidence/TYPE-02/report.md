# TYPE-02 — shorter pseudo-C

Outcome: a display-only pass (`ssa_reduce`) replaces pure machine arithmetic with a shorter form that has the
same bits, and the emitter writes a cast, a temporary or a helper only where the C needs it. Every analysis
still reads the SSA that `buildSsa` produced.

Measured on the 1130 recovered functions of the semantic fixtures (AArch64 and x86-64, `-O0` to `-Os`),
comments excluded:

| | Before | After |
| --- | --- | --- |
| Characters | 2 594 921 | 1 154 231 |
| Statements | 59 321 | 23 488 |
| Integer casts | 60 596 | 11 767 |
| Declared temporaries | 22 250 | 7 691 |
| `op_*` helper calls | 7 654 | 6 933 |

Checks:

- `expression_reduction_c`: 12 000 random computations at widths 1, 2, 4 and 8. Every value has the same bits
  before and after the pass, effects are unchanged, and pinned values stay. The C of 400 of them is compiled
  under UBSan and returns the value from an independent evaluator. Named cases fix the spelling of signed
  comparisons and the single evaluation of shared values.
- `semantic_differential`, `semantic_differential_fp`: the recovered C of these 1130 functions still equals its source.
- Full suites: corpus build 138 of 138, sanitizer build 75 of 75.

Defects found by these checks and fixed:

- An arithmetic shift of a literal used the width of `int` and shifted by more than 31 bits.
- A result returned in a vector register was not counted as used, so shared computations were written once per use.
- Without a prototype, an alternate result register lost its statement.

Limits: vector code keeps its `op_*` helpers. Large stack frames of i386 code without a frame pointer are still
long. Reviewed only by the author; no reader study was made.
