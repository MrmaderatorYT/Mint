# QA-06 — semantic suite

Outcome: every QA-06 class and every engine pass has a test that executes its result. Guide:
`docs/production/semantic-suite.md`. Map: `quality/semantic-coverage.json`, enforced by
`tools/mint_check_semantic_coverage.py`.

| Check | Result |
| --- | --- |
| Integer, control flow, calls, memory, patch (`semantic_differential`) | 499 equal to the source, 11 incomplete with an accepted reason, 0 wrong |
| Floating point and vectors (`semantic_differential_fp`) | 480 equal, 0 incomplete, 0 wrong |
| Known answers for lifted FP and vectors | 15557 checks, 0 failures |
| Host suites with the compiler corpus | 127 of 127 |
| Host suites under ASan and UBSan | 73 of 73 |
| Deliberate engine faults (`mutations.txt`) | 16 of 16 detected |

Targets: AArch64 and x86-64, Clang, `O0`, `O1`, `O2`, `O3`, `Os`. The analysed binaries are not executed.

## Defects found and fixed

Each one produced wrong output in a report marked complete, unless stated.

- A loop starting at the function entry lost its initial values. A body reaching below its entry was
  refused (155 functions in stripped Lua).
- `tbz`/`tbnz` used the tested bit number as the branch target.
- SSE compares decoded their predicate from an unrelated instruction id.
- A 16-byte stack store was cut to a 4-byte slot.
- `imul` with three operands left old flags. `f32`/`f64` locals lost bits as C floating types.
- An argument register that nothing had written was reported unbound at a call (incomplete, not wrong).
- `v8` to `v15` were treated as lost over a call.
- The IR of a Dalvik method with several blocks did not verify (refused).

## Limits

- Clang only. NaN payloads, FP exception flags and a rounding mode set by the program are not modelled.
- Accepted incomplete results: an unknown indirect callee, and an x86-64 `O0` switch whose selector is
  spilled between the bounds check and the table load.
- In `mutations.txt`, the entry-block fault stops the integer suite before it prints a total.
- Reviewed only by the author. Host only.
