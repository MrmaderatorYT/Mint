# CORE-03 · verification at stage boundaries

Task: CORE-03 / P0, phase B — verify at the boundaries loader → discovery → IR → normalized IR →
SSA → optimized SSA → AST. An invalid result is never published as usable pseudo-C; the safer lower
level and a plain reason are.

Owner: `roadmap_b_core_03`.

## 1. Defect found first: a landing pad could not carry a phi

The handover defect, reproduced from a clean tree before any edit:

```
$ app/hosttest/run.sh jni
  FAIL every write map built without error — first failure: analysis failed:
       bad-format: ssa boundary: phi 3 has an unset argument; the raw IR listing remains available
```

The earlier session had added exception successors to `SsaFunction::verify()`'s dominance successor
list so that a pad is seen as having the protected call as a predecessor, but had not extended the
phi arguments to match. The verifier therefore reported an unset argument on exactly the
exception-carrying path. `mint_probe` on the same library reported `verifier failures: 0 functions`,
so only the exception path was affected.

### Which side was wrong

**The builder. The verifier was right and was not silenced.**

The pad really can be entered from that call, so its phi really needs an argument:

1. The relation is validated, not guessed. `cfg.cpp` resolves an LSDA call-site region start to a
   real block, drops only unresolvable ranges (`unresolvedExceptionEdges()`), and attaches the edge
   between two real blocks.
2. The edge was already half-modelled. Dominance was computed over a graph that *included* exception
   targets, so phi placement had already created the phi at the pad and `predecessors` already named
   the call block. Only the argument write was missing: the form genuinely had a use with no
   definition, which is what `verify()` exists to catch.
3. The reaching value is knowable: the machine state at the throwing call, the callee's clobbers
   included, because the callee may have advanced state before it threw. That value is a real SSA
   definition that dominates the pad on every path.

Filling it makes every argument dominated, so the verifier's own dominance rule is satisfied rather
than bypassed. `checkExceptionEdgeFillsPhi` pins the answer: the exception argument must be a member
of that call's `clobbers`, and neither the pre-call nor the post-call constant of the same block.

### Fix

`app/src/main/cpp/mint/ssa/ssa_builder.cpp`

- `fillExceptionPhiArguments()`, called at the **first throwing call** of a block (block-end state
  only for the fallback-edge case, where the protected region start fell outside the analysed cut and
  the block no longer contains its call).
- The phi-argument ordinal is the edge's position among *this block's* edges *to that target*:
  static edges first, then earlier exception edges. A target that is both a static successor and an
  exception target is routine (a call falls through into its own handler), and using the exception
  index alone silently overwrote the fallthrough argument — the second bug the sweep exposed.
- The liveness out-set now includes exception successors, so pruned placement cannot drop the pad
  phi for exactly the values the handler reads.

`app/src/main/cpp/mint/ssa/ssa_function.cpp` — the verifier message names the source edge
(`phi N has an unset argument on the edge from block B`) instead of a bare slot number.

Measured effect on the real library, `mint_ssa_test` with the NDK `libc++_shared.so`:

```
before:  FAILURES  raw 0  normalize 0  ssa-build 0  ssa-verify 60
                   simplify 60  post-verify 0  defuse 60  live 60  types 60
after:   FAILURES  raw 0  normalize 0  ssa-build 0  ssa-verify 0
                   simplify 0  post-verify 0  defuse 0  live 0  types 0
         sweep clean
```

Recovered facts moved in the right direction too (parameters 4763 → 4899, structs 2134 → 2222):
the pad no longer reads the pre-call value as if the callee had not run.

## 2. Boundary matrix

Each stage has a negative fixture that makes its own gate reject, and the assertion set is the same
at every one: refused, attributed to the stage, safer level named, and no pseudo-C published.

| stage | rejection surface | fixture | assertion (`app/hosttest/control_flow_ast_main.cpp`) |
| --- | --- | --- | --- |
| loader | `Session::openPath` → `ElfImage::load`, reason returned, `analyzed_` false | file whose bytes are not a container | `stageBoundaries` L593-604: not ok, reason non-empty, nothing analysed, `analysis is unavailable` named, `cSource` empty |
| discovery | `Session::decompileReportFor` → `no analyzed function at this address` | raw `ret` imported and analysed, then an address discovery never proved | L606-619: raw import and analysis succeed, entry proven, `0x9000` refused, `no analyzed function` named, `cSource` empty |
| IR | `verifyIrBoundary(…, kStageIr, "the raw IR/SSA listing", …)` | out-of-range `successors` | `published(danglingResult, "ir", "out-of-range successor", &dangling)` |
| IR, exception relation | same call, exception targets checked by `IrFunction::verify` | out-of-range `exceptionSuccessors` target | L652-656: not ok, `published(orphanResult, "ir", "out-of-range exception successor", &orphanPad)` |
| normalized IR | `verifyNormalizedBoundary` | register field spanning two storage units | `published(spanningResult, "normalized-ir", "whole storage unit", &spanning)` |
| SSA, exception relation | `decompileSsa` → `rejectStage(…, kStageSsa, …, "the raw IR listing")` | exception-pad shape with one phi argument unfilled — the shape the original defect produced | L659-739: build ok, unset breaks the contract, `kBadFormat`, `ssa boundary: ` prefix, no C, `raw IR listing` named, `edge from block 0` named |
| SSA | same | use naming a value past the end | `published(ssaResult, "ssa", "invalid use", nullptr)` |
| AST | `emitControlFlowAst` failure → labelled CFG, rolled back to the pre-AST stream position | duplicated original edge | `ast boundary` row, `partial` + usable, exactly one `block_1:;`, `original labelled CFG retained` |

`published()` (`control_flow_ast_main.cpp` L559) is the shared negative assertion: not usable, no
`cSource`, stage in the verdict, finding in the reason, `remains available` present, lower level
still renders. No boundary publishes a fallback as usable output.

Positive halves keep the negatives honest: `stage_clean` must pass every gate and publish C, and the
filled pad (`stage_pad`) must pass every gate, publish C, and record no `boundary` row. The pad C is
compiled with `-fsanitize=undefined` and executed by the `stage_boundary_generated_c` test.

## 3. Emitter gap the pad fixture exposed

The pad C did not compile: `((uint64_t(*)(void))call)(0x9000)` claims zero parameters and is then
called with one. `app/src/main/cpp/mint/decompile/c_emitter.cpp` now spells the address-callee cast as
`((uint64_t(*)(uintptr_t))call)(0x9000)` — the address is the first argument, so it is the first cast
parameter too — and an empty parameter list no longer becomes `void`. Named callees with a valid
prototype are unchanged (`tail_call_ir` and `analysis_depth` still assert `(*)(void)`).

## 4. Documentation

`docs/production/exception-flow-boundary.md`: rule 5 corrected (the edge now joins the dominance
graph, so an unset pad argument is a verifier failure, not a tolerated shape) and a new
"SSA view of an exception edge" section recording the block-scoped edge metadata limitation — the
argument is attributed to the block's first call, a region start later in the block falls back to
block-end state, several call sites sharing one pad collapse into one edge; sound for dominance,
approximate for line accuracy, with `ExceptionRegion::start` left as the authority.

## 5. Commands with results

```
$ python3 tools/mint_roadmap.py verify
ledger: 118 tasks, 10 hard gates, ok                                   (exit 0)

$ ctest --test-dir build/hosttest -R 'ssa|control_flow_ast|decompile|exception_metadata' --output-on-failure
1/4 Test #14: ssa_opaque_join ..................   Passed    0.19 sec
2/4 Test #33: exception_metadata ...............   Passed    0.10 sec
3/4 Test #34: control_flow_ast .................   Passed    0.21 sec
4/4 Test #104: real_exception_metadata .........   Passed    0.30 sec
100% tests passed out of 4                                             (exit 0)

$ ctest --test-dir build/hosttest -R '^stage_boundary_generated_c$|^control_flow_ast$' --output-on-failure
2/2 Test #35: stage_boundary_generated_c .......   Passed    0.33 sec
100% tests passed out of 2                                             (exit 0)

$ ./build/hosttest/mint_ssa_test
SSA checks passed: 12 values, 1 phis, 1 entry values, 1 parameters   (exit 0)

$ ./build/hosttest/mint_ssa_test <ndk>/libc++_shared.so
FAILURES  raw 0  normalize 0  ssa-build 0  ssa-verify 0
          simplify 0  post-verify 0  defuse 0  live 0  types 0
sweep clean                                                            (exit 0)

$ ./build/hosttest/mint_probe <ndk>/libc++_shared.so
boundary overruns      : 0 (0.00%)
verifier failures   : 0 functions  <- structurally clean

$ app/hosttest/run.sh jni
ALL JNI CHECKS PASSED
platform JNI contracts: 250 checks, 2 failures
```

The two `PlatformJniProbe` failures (patch-overlay diff/transfer, not boundaries) reproduce with the
emitter change stashed, so they are pre-existing and outside this task:

```
FAIL semantic comparison consumes target persistent patch overlay without automatic transfer
FAIL transfer preview maps exact instruction offsets and preserves target conflicts
```

## 6. Limits

- Exception edge metadata is block-scoped; see section 4 for what that costs and what it does not.
- An `intrinsic` is not a call for edge-filling purposes (`isCall` excludes it); its block falls back
  to the block-end fill even though an intrinsic may throw. Explicit and documented, not silent.
- `optimized-ssa` has no dedicated negative fixture: the only reachable rejection is
  `simplifyIr` returning `kBadFormat` with its own "IR simplification produced invalid IR" message,
  and the post-optimisation `verifyIrBoundary(…, kStageOptimized, …)` sits behind it, so no hand
  fixture reaches the second check without the first.
- `decompileSsa` does not call `simplifySsa`, so the SSA-level simplifier is exercised by
  `mint_ssa_test` but is not part of the shipped pipeline.
- The pad fixture's generated C reads an uninitialized `in_0` (the condition temp has no producing
  instruction in a hand-built fixture); it compiles and runs under UBSan but the value is not
  asserted.
