# ISA-02 — ordinary compiler idioms on AArch64 and x86-64

Outcome: compiler-generated scalar code, frames, addressing, calls, returns, stack protection and
position-independent code from the test corpus lift without an unmodelled instruction.

- **Leaving a function.** A branch to another function is a call and a return when the machine frame proves
  it. Imports that never return end the path, and so do functions proven to reach only such calls.
- **Stack protection.** The thread pointer read is modelled on AArch64; the failing path ends at the import.
- **Defects fixed.** Bitwise SSE operations no longer change CF/OF. Return registers named by an ABI model are
  kept by the simplifier again (present since 0.9).

## Fallback measurement

Stripped Lua 5.5.1, `-O2`, every discovered function. Reasons are counted once per function.

| Reason | AArch64 before | after | x86-64 before | after |
| --- | --- | --- | --- | --- |
| Missing continuation | 177 | 1 | 84 | 2 |
| Branch leaves the function | 130 | 1 | 112 | 0 |
| Discovery incomplete | 181 | 8 | 224 | 54 |
| Unmodelled instruction | not recorded | 0 | not recorded | 0 |

"Before" counted 86 import stubs per file as functions; "after" excludes them and also has fewer false
functions, so percentages of the two columns are not comparable. `fallback-after.json` has all reasons and
the mnemonic list, which is empty.

Complete results stay at 77 of 696 and 74 of 691. The dominant remaining reason is an unverified call
signature, which stripped code cannot supply. It is not an instruction gap.

## Checks

- `compiler_idioms`: 8 binaries, 96 functions. `semantic_differential`: 549 equal, 11 accepted partial,
  0 different. `_fp`: 480 equal.
- Full suites: 128 of 128 (`ctest-corpus.log`), 73 of 73 with ASan+UBSan (`ctest-sanitizers.log`).

Limits: Clang only (NDK 25.1 and 28.2); no GCC or MSVC. Host only. Reviewed only by the author.
