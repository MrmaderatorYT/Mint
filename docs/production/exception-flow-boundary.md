# Exception and unwind flow boundary (DBGDATA-05)

Status: implemented in `analysis/exception_metadata.{h,cpp}`, `analysis/cfg.{h,cpp}`,
`analysis/code_analyzer{,_state}.{h,cpp}`, `ir/{ir_function.h,lifter.cpp}`,
`ssa/{ssa_function.h,ssa_function.cpp,ssa_builder.cpp}` and `decompile/c_emitter.cpp`.
Pinned by the exception host suite (`exception_metadata`) on the linked
`aarch64`/`x86_64` `cxx_exceptions.cpp` fixtures, by the pad fixtures in the SSA suite
(`checkExceptionEdgeFillsPhi`) and the stage-boundary suite (`stage_pad`), which drive a
filled pad and an unfilled pad argument through the boundary gates, and by `unwind_semantics`,
which runs the recovered C beside its C++ source with a throw at every step.

The rule this page protects: **an exception edge never disappears because the structurer
found a prettier shape.** Where `try`/`catch` reconstruction is unproven, the low-level
landing-pad edge and its support boundary stay visible.

## What is modelled

For ELF Itanium zero-cost exceptions, a validated CIE/FDE `zL` pointer and the LSDA
call-site table give three facts per call site: a protected byte range, the landing pad it
dispatches to, and the ordered action chain. Analysis decodes **landing pads as body
instructions** and records `ExceptionRegion{start, end, landingPad, actions}` on the
function. Descent can never reach a pad by itself — the runtime enters it — so pads are
decoded by their own bounded walk and are excluded from both cut passes
(`detachEntryCuts`, `detachAbsorbedEntries`), which would otherwise delete them as
unreachable.

## Why the edge is a separate relation

`ControlFlowGraph::successors` stays the **static** successor set. Exception edges live in
`BasicBlock::exceptionSuccessors` / `exceptionPredecessors`, and only there:

- dominance, predecessor lists, phi placement and AST structuring keep their existing
  meaning, so the structurer is not taught about unwinding in one risky change;
- an edge can never be *both* static and exceptional, so nothing is double counted;
- a pad reached only by the unwinder stays unreachable in the static graph. The structurer
  therefore takes its existing honest labelled-CFG fallback for such bodies instead of
  inventing nesting, and the pad is emitted as its own labelled block;
- `ControlFlowGraph::edgeCount()` remains the static count; `exceptionEdgeCount()` reports
  the other relation; `unresolvedExceptionEdges()` counts validated regions whose start or
  pad had no block, so a lost target is a number and a warning, not silence.

The negative pair is a property of the model, not of one test: an exception target never
appears in a static successor list, so a landing pad cannot be folded into normal flow.

## Support states

`ExceptionSupport` is carried from analysis through IR/SSA into the emitted text.

| state        | meaning                                                             | text |
| ------------ | ------------------------------------------------------------------- | ---- |
| `kAbsent`    | no LSDA pointer for the frame (`noexcept`, C, non-throwing body)    | "No LSDA for this body … does not prove it cannot throw" |
| `kDecoded`   | LSDA parsed; regions and pads are low-level evidence                | "may unwind to …" / "landing pad: entered only by N exception edge(s)" |
| `kUnreadable`| an LSDA pointer is set but cannot be decoded                        | "Exception support boundary: …" plus an analysis warning |

`kAbsent` is the conservative default and never a claim that the body cannot throw. A
`noexcept` function compiled with `-funwind-tables` is the interesting middle case: clang
gives it an LSDA whose catch-all pad calls `__clang_call_terminate`, so it does get an edge
— which is correct, and still not a reconstructed `catch`.

`kUnreadable` keeps the body: the protected calls and the decoded instructions stay, the
action chain is not decoded, no region is invented, and the report says so.

## What the user sees

A body with an exception edge is reported `partial` with the diagnostic
`Exception unwind control flow is kept as a low-level landing-pad edge; try/catch is not
reconstructed` (`analysis=exception`, worst site first). Both ends are marked in the text,
so a reader can follow the edge without leaving pseudo-C.

## Regions that span several blocks

One LSDA call site routinely covers a whole `try` body with branches in it. Every block that
holds a decoded call inside the range gets its own edge to the pad; blocks in the range without
a call, and calls outside it, get none. Only when no overlapping block holds a decoded call does
the first overlapping block keep the edge.

## Rules

1. A validated pad address is a block leader. A pad is never absorbed into the block
   before it.
2. Pads and their out-of-frame fallthrough belong to the protecting body, so a body that
   can throw keeps its pad even when a cut would otherwise remove it.
3. An exception edge is attached only from a resolved protecting block to a resolved pad
   block; otherwise it increments `unresolvedExceptionEdges()` and produces a warning.
4. Snapshot restore and incremental patch re-derive regions from current LSDA bytes and
   re-validate pad membership; cached region data is never trusted.
5. An exception edge never disappears, and the SSA form must agree with it. The edge is
   added to the dominance graph only (never to `successors`), so a pad is a real
   predecessor for dominators, phi placement, verifier arity and liveness; a pad that
   carries a phi gets an argument for the exception edge like for any other. Leaving that
   argument unset is a verifier failure, not a tolerated shape.

## SSA view of an exception edge

`ssa_builder` appends each `exceptionSuccessors` target to the dominance graph after the
static successors. That makes the pad reachable, puts the protecting block in its
predecessor list, and fills the corresponding phi argument with the machine state **at the
throwing call** — the callee's clobbers included, because the callee may have advanced
state before it threw. Values defined after the call in the same block do not reach the
pad; that is what the phi is for.

### Every edge leaves from one call

`ExceptionCfgEdge::calls` names the calls of the block that the protected range covers.
`separateProtectedCalls` ends a block at each of them, so an edge leaves a block that ends with the one
call that can throw, and a handler reads the values of that moment.

- The unwinder writes the registers that carry the exception and its selector. Every pad starts by leaving
  them undefined, and the text shows them as `op_exception_object()` and `op_exception_selector()`.
- A pad that ordinary code also enters, with other values in those registers, gets that start as a block of
  its own.
- On x86 the unwinder drops arguments that were pushed for the call (`DW_CFA_GNU_args_size`). Such an edge
  enters the pad through a block that moves the stack pointer up.
- A range without a decoded call keeps its edge on the last piece of its block, with the state at the end of
  that block.

## Explicitly unproven

- Which `catch` clause matches at runtime, ordered `catch` dispatch, and nested
  `try`/`catch` nesting: pads are inventoried, not matched.
- ARM EHABI, SjLj and SEH. Only the Itanium LSDA encodings above are read.
- Runtime unwinding, cleanup execution and rethrow behaviour.
- A pad that is also another function's entry stays shared code and can end up unresolved
  for the protector, counted rather than guessed.
