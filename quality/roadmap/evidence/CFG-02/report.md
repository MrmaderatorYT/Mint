# CFG-02 — compiler switch idioms

Outcome: one proof over register SSA replaces two instruction patterns (AArch64 and x86-64). It recovers the
jump tables Clang emits on all native architectures, in ELF, PE and Mach-O images.

Rule: the index is bounded on every path to the dispatcher, the branch operand is computed from that same
value, every entry is immutable file data, and every target decodes. The labels are exported only after the
proof holds again with all case bodies in the graph. A direct branch out of the function without a known
callee keeps the function open.

`switch_matrix` compiles 19 switch shapes (relative, absolute, scaled, `tbb`/`tbh` and GOT-relative tables,
normalized index, masks, shared targets, holes, default exits, two-level tables) for 12 targets at `-O0`,
`-O1`, `-O2` and `-Os`. For every selector the interpreter runs the lifted code, compares the result with the
host build of the source and checks that the case label names the block that was entered. 15 or 16 of the 17
or 18 functions per build are proved; the rest are listed below and stay partial.

Defects found and fixed:

- `-O0` code reloads the index from the stack. The memory analysis now supplies the stored value.
- Indirect jumps inside a landing pad were neither counted nor followed. The saved analysis disagreed with its
  function, so the r28c x86-64 `libc++_shared.so` ran full discovery on every reopen (BLK-07). It now restores:
  8.8 s instead of 27.2 s on the host. Regression: `real_exception_metadata`, `exception_fixture_switch`.
- i386 functions that read the program counter with `call next; pop` were cut off after the call.
- An x86-64 call to the next function was briefly taken for that idiom. It is limited to i386 with a `pop`.

Limits: a table behind an unreachable default has no range test; a 64-bit selector on a 32-bit target is
tested by a subtraction chain. Both stay unresolved. GCC and MSVC tables are not compiled here (QA-05).
Reviewed only by the author.
