# ABI-02 — call-input binding proof

Outcome: a call input now binds a callee parameter only when value provenance, width and storage
location all agree with the convention. A matching register number, a neighbouring assignment and a
convenient predecessor degrade to `unproven` instead of binding.

## Change

- `app/src/main/cpp/mint/analysis/abi_model.{h,cpp}`: one convention table (`conventionLayout`) is now
  the single source for `Builder::configure()` and the new `abiArgumentSlots()` /
  `defaultAbiConvention()`. Register slots carry the register byte offset, stack slots the caller SP
  offset (return address, Windows shadow space), so a proof is checked against the same table the
  placement uses.
- `app/src/main/cpp/mint/analysis/interprocedural_prototypes.{h,cpp}`: per call input
  `PrototypeBindingState` (`kNoBinding` / `kUnproven` / `kProven`) with a stable reason. Register slots
  need the value in exactly that register with a proven width matching the slot or the parameter;
  stack slots need a store into the exact displacement inside the call block. Unproven inputs no longer
  widen the parameter or constrain the caller. Untouched slots stay proven (the ABI still places the
  value there) and constrain the caller position directly, since no SSA value carries its origin.
- `app/src/main/cpp/mint/prototype_session.cpp`: the report prints the binding state per ABI position
  and, per call input, the reason it stayed unproven.
- `docs/production/abi-binding-contract.md`, `docs/production/support-matrix.json` (aapcs64/sysv64
  limits and suites).

## Verification

`quality/roadmap/evidence/ABI-02/interprocedural.log` — 118 checks, 0 failures.
`quality/roadmap/evidence/ABI-02/aapcs_aggregate.log` — 121 checks passed.
`quality/roadmap/evidence/ABI-02/ctest.log` — 13/13 tests pass in an isolated build dir
(`build/abi-02`), covering `interprocedural_prototypes`, `aapcs_aggregate_storage`,
`signature_libraries`, `analysis_depth`, `riscv_calling_conventions`, `big_endian`,
`program_recovery`, `memory_phi_semantics`, `tail_call_ir` and the interprocedural session/type
suites.

Positive cases: AAPCS64 and SysV64 full-width and byte bindings, and an x86-64 stack argument proven by
a store at entry SP+8. Negative cases: a call-clobbered slot, a 32-bit write in a 64-bit slot, a store
at SP+16 for the SP+8 position, and a convention paired with the wrong architecture.

## Output affected

`Session::interproceduralText` (CLI/JNI `interproceduralText`) now distinguishes proven and unproven
positions and lists the unproven reasons. Pseudo-C is unchanged by this task.

## Limits

- Stack inputs are only proven by a store inside the call block; a store further up the dominator chain
  stays unproven.
- Stack positions are published as a fixed tail of eight; a parameter beyond it is absent, not guessed.
- Windows targets still use the SysV64 default for inference; the slot table already carries the
  Windows order, offsets and shadow space.
- Variadic unnamed arguments are still not modelled.
- Bindings are audited on register values only; FP/aggregate argument proof stays with ABI-03.
