# ABI-04 — arguments of calls, stack parameters and tail calls

Outcome: a declared argument is the value that reaches the call on every path, declared stack parameters keep
their value when the function changes them, and a proven tail exit with floating-point, stack or aggregate
arguments is written as a call and a return.

Defects found by new source comparisons and fixed:

- A declared stack parameter that was written, passed by address or read in pieces was read from uninitialized
  memory in the recovered C, with status `complete`. It is now stored into its slot at the function entry.
- When two paths gave an argument register different values, the emitter walked the dominators and silently took
  a stale one. Argument registers of declared calls are now explicit operands before SSA, and the reaching
  definition is a data-flow over all paths that says "unknown" when they disagree.
- On x86-64 a lowered tail exit read its stack arguments one slot off, because the return address was still on
  the stack.
- A tail exit whose handler takes floating-point or stack arguments stayed an opaque transfer although both
  declarations agree. It is lowered when `tailTransferForwards` proves the same convention, result storage,
  hidden result and enough argument area. Incompatible declarations keep `op_tail_transfer`.
- An argument whose only value is a register the caller's declaration does not pass was printed without a
  warning. The report is partial and names the argument.

Checks:

- `semantic_differential`: new cases `bump`, `stack_after_call`, `stack_changed`, `tail_stack_same`,
  `tail_stack_moved`, `joined_argument`; AArch64 and x86-64 at `-O0`, `-O1`, `-O2`, `-O3`, `-Os`: 610 functions
  equal to the source, 10 reported incomplete (`unknown_call`, by design), none wrong.
- `semantic_differential_fp`: new cases `tail_f64`, `tail_f32`, `joined_f64`: 510 equal, none incomplete, none wrong.
- `control_flow_ast`, `x86_tail_calls`, `tail_call_ir`, `tail_call_state`, `tail_call_generated_c`: refusals, edits, undo and
  reopen of the project against a fresh analysis.
- The new fixtures changed what Clang emits, so two rows of `quality/isa-inventory.json` were measured again:
  Thumb `eormi` and x87 `fst` no longer occur in the compiled sample.

Limits: indirect tail calls are not proven; tail exits are lowered for AArch64 and x86-64 only; arguments of
undeclared calls keep the old, shorter rule. Clang only. Reviewed only by the author.
