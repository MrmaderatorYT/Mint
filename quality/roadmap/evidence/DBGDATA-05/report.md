# DBGDATA-05 evidence — exception/unwind flow survives structuring

Task: P0, roadmap section 6. Requirement: an exception edge must never vanish because the
structurer found a prettier shape. Where `try`/`catch` reconstruction is unproven, keep the
low-level landing-pad edge and its support boundary visible (explicit marker plus
diagnostic), and keep the fallthrough/abrupt-exit distinction in the structured body.

## Design

Exception edges are a **separate CFG relation**, never folded into `successors`:

- `ExceptionRegion{start, end, landingPad, actions}` is recorded from validated LSDA call
  sites; `decodeExceptionHandlers` decodes pads into the protecting body (descent cannot
  reach them), bounded by the FDE extent and the first foreign function entry.
- Pads are leaders and are exempt from both cut passes (`detachEntryCuts`,
  `detachAbsorbedEntries`), so a pad reached only by the unwinder is not deleted as
  unreachable.
- The CFG carries `exceptionSuccessors` / `exceptionPredecessors` and a `landingPad` flag.
  `successors`, `predecessors`, phi placement, structurer and `edgeCount()` keep their
  static meaning; exception targets join only the dominance graphs of SSA verify, the SSA
  builder and the emitter, so a pad instruction with a value use still dominates.
- Structuring therefore keeps its existing honest labelled-CFG fallback for bodies with
  pads instead of inventing nesting, and every pad stays an emitted labelled block.
- The emitter marks both ends (`landing pad: entered only by N exception edge(s)` /
  `may unwind to block_N [cleanup+catch-type]: low-level exception edge, try/catch not
  reconstructed`) and records `partial` with `analysis=exception` coverage.
- Support states: `kAbsent` (no LSDA pointer; nothing claimed, and never "cannot throw"),
  `kDecoded`, `kUnreadable` (LSDA pointer set but undecodable → boundary plus diagnostic,
  no region invented, analysis warning, text line).
- Snapshot restore and incremental patch re-derive regions from current bytes and
  re-validate pad membership; pads are walk roots in the restore validator; cached callees
  are treated as a superset of what final membership re-derives.

Negative pair honoured by construction: an exception target never appears in a static
successor list, so a pad cannot be folded into normal flow; a body with no LSDA gains no
edge however many calls it makes.

## Cases covered

| case | where |
| --- | --- |
| LSDA-backed try/catch, AArch64 | `corpus/aarch64-exceptions.so` |
| x86-64 equivalent | `corpus/x86_64-exceptions.so` |
| x86-32 equivalent | `corpus/x86_32-exceptions.so` |
| big-endian AArch64 | `big_endian_exceptions` ctest (`aarch64-be-exceptions.so`) |
| call inside a protected range that can throw | `the protected range covers a call that can throw` |
| pad reached only by the exception edge | `a landing pad is reached only by its exception edge` |
| `noexcept`/no-LSDA body claims nothing | `no-LSDA body gains no exception edge`, `No LSDA for this body` in text |
| missing/unreadable LSDA keeps the edge with a diagnostic | `kUnreadable` tests + patch-the-encoding case |
| restore/reopen preserves the edges | `restore reproduces the same exception edge count` |
| negative: plain sequential call gains nothing | `an unprotected call gains no exception edge` |
| negative: pad not folded | `an edge is either static or exceptional, never both` |

## Commands and results

```
# unit / synthetic metadata, no corpus
build/hosttest/mint_exception_metadata_test
  exception metadata: 1293 checks passed

# corpus, three ISAs
build/hosttest/mint_exception_metadata_test \
  corpus/aarch64-exceptions.so corpus/x86_64-exceptions.so corpus/x86_32-exceptions.so
  exception metadata: 1593 checks passed

# ctest subset (exception + unwind + CFG + decompile/SSA/state)
ctest -R "exception|unwind|control_flow_ast|program_cache|program_recovery|^ssa|stack_analysis|^feature"
  100% tests passed out of 10   (real_exception_metadata, big_endian_exceptions,
                                 unwind, control_flow_ast, program_cache,
                                 program_recovery, ssa_opaque_join, stack_analysis,
                                 feature_demo, ...)

# decompile / semantic suites run directly
mint_unwind_test mint_control_flow_ast_test mint_program_cache_test
mint_program_recovery_test mint_x86_switch_test mint_ssa_test mint_stack_analysis_test
mint_feature_test mint_tail_call_ir_test mint_indirect_flow_test
mint_analysis_depth_tests mint_memory_phi_tests
  all exit 0
```

## Files

- `app/src/main/cpp/mint/analysis/cfg.{h,cpp}`
- `app/src/main/cpp/mint/analysis/exception_metadata.{h,cpp}`
- `app/src/main/cpp/mint/analysis/function.h`
- `app/src/main/cpp/mint/analysis/code_analyzer{,_state}.{h,cpp}`
- `app/src/main/cpp/mint/ir/ir_function.{h,cpp}`, `ir/lifter.cpp`
- `app/src/main/cpp/mint/ssa/ssa_function.{h,cpp}`, `ssa/ssa_builder.cpp`
- `app/src/main/cpp/mint/decompile/c_emitter.cpp`
- `app/hosttest/exception_metadata_main.cpp`, `app/hosttest/fixtures/cxx_exceptions.cpp`
- `docs/production/exception-flow-boundary.md`

## Explicitly unproven

- No `try`/`catch` nesting, no runtime catch matching, no cleanup/rethrow execution.
- No ARM EHABI, SjLj or SEH; Itanium LSDA only.
- A protected range spanning several blocks is attributed to the first overlapping block;
  a range that starts past the analysis cut falls back to the last block before it and is
  counted in `fallbackExceptionEdges()` rather than being dropped.
- A pad that is also another function's entry, or outside a sane distance, stays
  unresolved (`unresolvedExceptionEdges()` plus a warning).
- `kAbsent` never proves the body cannot throw; an empty protected range with no landing
  pad is inventoried but gains no edge.
- x86-64 `noexcept` body currently has no call-ending block, so the plain-call negative case
  is exercised on AArch64 and x86-32 only.


## Lead review and current-tree rerun · 2026-12-22

Lead review found one lost-edge defect, reproduced by a failing test first: a protected range spanning several
blocks produced an edge only from its first block. `ControlFlowGraph::build` now attaches an edge from every
block holding a decoded call inside the range. The "attributed to the first overlapping block" limit above no
longer applies; the first-block and preceding-block fallbacks remain for ranges with no decoded call.

Test: `multiBlockRegion`. Synthetic 1298 checks; compiler binaries 1598; big-endian AArch64 1394; all pass.
Still a limit: SSA state on the edge is taken at the block's first call (see the boundary document).

Full host ctest on this tree (ASan+UBSan): 115/117. The two failures, `production_upstream_elf64_{aarch64,x86_64}`,
need the unfetched upstream corpus manifest and failed identically before these edits.
Per-test list: `quality/roadmap/evidence/FMT-05/ctest-2026-12-22.log`. JNI suite: 270 checks, 0 failures.

## Values at a landing pad · 2026-12-23

Defect in the closed task, found while MEM-03 was built: an exception edge stood for its whole block. A handler
read what a variable became after the block, or the result register of a call that never returned.

Fix: `separateProtectedCalls` (`ir/ir_function.cpp`) ends a block at every call that can throw, and a pad starts
with the values of that call. The registers the unwinder writes are shown as `op_exception_object()` and
`op_exception_selector()`. On x86 the edge also accounts for arguments that the unwinder drops from the stack.

Test: `unwind_semantics`. Nine C++ functions, AArch64, x86-64 and RISC-V, five option sets. Every marked edge
becomes a jump, and the recovered C runs beside the source with a throw at every step.

| | Builds that differ from the source | Exception edges |
| --- | --- | --- |
| before | 15 of 15 | 312 |
| after | 0 of 15 | 459 |

`exception_metadata` on the compiler binaries: 1377 checks. Reviewed only by the author.
