# CFG-03 — case index → target from discovery to pseudo-C, completed only with proof

Outcome: an AArch64 jump table now closes a function only when its range test, index value,
table bytes and case bodies are all proved, and the proved `index → target` map reaches IR, SSA,
the AST and pseudo-C. x86-64 already worked this way and is unchanged.

## Reproduced defects

`mint_arm64_switch_test` was written first and run against the previous engine
([before](arm64-switch-before-2026-12-22.log), 37 failures). The old AArch64 recovery matched
text in a 20-instruction window. It marked the function **complete** in ten unsafe cases:

- no range test at all, a path around the test, or the wrong edge of the test;
- a signed test, an index changed after the test, or unknown upper index bits;
- a writable table, a table not backed by file bytes, or one a relocation can overwrite;
- a case body that jumps back to the dispatcher with an untested index.

It also kept only the target set, so the case values were lost and pseudo-C switched on the
target address.

Found by reading and fixed, without a test that isolates the old behaviour:

- `recoverBranchTargets` dropped excluded targets and still reported the jump as resolved;
- the late IR heuristic could add edges from an unproved bound or an open-ended table scan.

## What proves a table now

`analysis/guarded_switch.{h,cpp}` works on register SSA. It requires:

- an unsigned bound below 256 on every path to the dispatcher. For a rotated loop, where the
  index is a phi, each incoming edge needs its own test;
- the load to use that same SSA value;
- every entry read from a uniquely mapped, read-only, relocation-free, file-backed range, giving
  an aligned executable target that is not another function's entry.

The analyzer then accepts the tables of a function together, and only when every indirect jump
in it is resolved and every case is decoded. Otherwise the edges are **candidates**: the case
bodies are still discovered, but the function stays incomplete and no case label is published.
Restore, patch, undo and redo re-prove the table from current bytes.

## Evidence

| Check | Result |
| --- | --- |
| [AArch64 switch test](arm64-switch-after-2026-12-22.log), synthetic and Clang O1/O2/O3/Os | 5480 checks, 0 failures |
| [Full ctest](ctest-2026-12-22.log), ASan+UBSan | 117 of 119 pass |
| [JNI contracts](jni-2026-12-22.log) | 270 checks, 0 failures |
| [Four NDK libraries](ndk-survey-2026-12-22.log) | 12 → 23 tables, none lost, 19 with a proved case map |

The two ctest failures are `production_upstream_elf64_*`: the upstream corpus is not fetched on
this machine (`corpus/upstream/manifest.json` is missing). They failed the same way before.

## Limits

- Analysis of the four libraries took about 1.8 to 2.8 times longer (libc++ 1.19 s → 2.24 s),
  because new case bodies need further discovery rounds.
- One 49-target table in each surveyed library stays a candidate. Traced in libc++, it is
  libunwind's `evaluateExpression`: a case uses the NEON `ext` instruction, which the lifter reports with unknown register effects.
- An index spilled to the stack (`-O0`) is not proved, so such functions stay incomplete.
- Proved case maps exist for AArch64 and x86-64 ELF64. On other architectures the late heuristic
  may still add edges to the IR, now only from read-only tables, and discovery keeps those
  functions incomplete. That read-only check has no dedicated test.
- 6 of the 19 proved tables close their function. The others sit in functions that were already
  incomplete for another reason, such as control falling past a call that never returns.
