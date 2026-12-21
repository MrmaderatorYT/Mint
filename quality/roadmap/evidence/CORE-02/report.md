# CORE-02 — explicit unknown effects for unrecognised semantics

Task: CORE-02 / P0, phase B (roadmap §3). Definition of Done: roadmap §15.
Owner: `roadmap_b_core_02`. Revision: working tree on `4dcfdf3` (uncommitted).

## Outcome

Every MintIR opcode now has an effect row that answers each dimension the task
names — control flow, memory read/write/escape, implicit register access, flags,
exception, ordering. "Unknown" is a stored value (`Effect::kUnknown`), not the
absence of one, and the deletion predicate is derived from the row so that an
undescribed opcode is a side effect by construction. The two passes that decided
"is it an intrinsic" by comparing opcodes (`simplifyIr`, `simplifySsa`) now ask
the row instead, so a future opcode with unknown effects inherits the conservative
answer without an edit. The def-use index records the clobber definitions a call
or intrinsic creates, which it previously dropped.

The one intrinsic case is now stated rather than implied: `kIntrinsic` is the
only emitted opcode whose whole row is `kUnknown`, plus `kInvalid`. Everything
else is described, including calls, which are `kMay` on every dimension with a
different *identity* of access and unknown control (a callee may not return).

## Changed files

- `app/src/main/cpp/mint/ir/ir_op.h` — `Effect`, `ControlFlow`, `OpEffects`,
  `opEffects`, `hasSideEffect`, `readsImplicitState`, `undescribedEffects`.
- `app/src/main/cpp/mint/ir/ir_op.cpp` — one effect row per opcode, kept in step
  with the opcode enum by the existing `static_assert`; row for out-of-range
  opcodes; `undescribedEffects`.
- `app/src/main/cpp/mint/ir/ir_simplify.cpp` — both implicit-register-read tests
  derive from `readsImplicitState` instead of naming `kIntrinsic`.
- `app/src/main/cpp/mint/ir/dataflow.cpp` / `dataflow.h` — `SsaDefUse::defs`
  records clobber definitions.
- `app/src/main/cpp/mint/ssa/ssa_function.cpp` / `.h` — the hardcoded
  `hasSideEffect` switch is gone; the inline rule in `ir_op.h` replaces it.
- `app/hosttest/ssa_main.cpp` — eight checks, listed below.
- `docs/production/ir-effects.md` — the model, the fail-closed rule, the
  classification and the limits.
- `docs/production/support-matrix.json` — `elf64_scalar_lift` and
  `elf64_scalar_decompile` limits state the unknown-effect rule.
- `app/src/main/cpp/mint/program_session.cpp` — three `:::write` typos from
  another task's in-flight edit; without them the engine does not compile.

## Classification of the unknown cases

| Opcode | `control` | memory R/W/E | register R/W | flags R/W | trap | ordering |
| --- | --- | --- | --- | --- | --- | --- |
| `kIntrinsic` | unknown | unknown | unknown | unknown | unknown | unknown |
| `kInvalid` | unknown | unknown | unknown | unknown | unknown | unknown |
| `kCall`, `kCallInd` | unknown | may | may / may | may / may | may | may |
| `kTailCall` | terminates | none | may / none | none | may | may |

Why the intrinsic stays unknown and is not guessed: the row is the fallback for
an instruction the lifter does not model, so any value other than "unknown" would
be a claim about a specific instruction. Calls are described instead because the
ABI does establish that *some* register, memory and flag access happens; only
which one is missing, so `kMay` is the honest answer and `control` carries the
unknown part.

## Tests

All in `app/hosttest/ssa_main.cpp`, run by CTest `ssa_opaque_join`:

1. `checkEffectTable` — one row per opcode, only `kInvalid`/`kIntrinsic` may be
   undescribed, undescribed means side effect, `terminator` agrees with `control`,
   pinned classifications for arithmetic/load/store/divide/atomic/fence/call/
   intrinsic, out-of-range opcode reads the undescribed row.
2. `checkUnknownMemoryDoesNotFold` — negative pair: a load folds onto a stored
   value with no barrier in between and loses the reaching value across an
   intrinsic.
3. `checkUnknownWriteKillsStore` — a load after an intrinsic plus a second store
   reaches the second store, never the stale pre-intrinsic value.
4. `checkFlagsUnknownAfterOpaqueOp` — a flag read after an intrinsic resolves to
   the intrinsic's definition, not the earlier flag write.
5. `checkSimplifyKeepsUnknownAndOrders` — `simplifyIr` keeps the intrinsic and a
   memory fence in place, still folds fully described operands, and drops an
   unused described op.
6. `checkImplicitRegisterRead` — a register copy survives `simplifySsa` across an
   implicit register read and is removed when nothing reads implicitly.
7. `checkDefUseContainsClobbers` — a clobber value records its defining
   instruction in `SsaDefUse::defs`.
8. `checkEffectTable` ordering/negative coverage is also the guard for the
   "missing description must not be read as `kNone`" rule.

### Red/green

`quality/roadmap/evidence/CORE-02/red-green.log`: the same suite with
`opEffects(kIntrinsic)` forced to an all-`kNone` row (the "silence is a default"
bug) fails `checkEffectTable`, `checkSimplifyKeepsUnknownAndOrders` and
`checkImplicitRegisterRead`; with the real row all pass. The transcript also
records that the two failures that needed the descriptor are exactly the two
passes that used to spell `kIntrinsic` by hand.

## Commands and results

```
$ cd build/hosttest && cmake --build . --target mint_ssa_test -j4     # ok
$ ./mint_ssa_test
SSA checks passed: 12 values, 1 phis, 1 entry values, 1 parameters     # exit 0

$ ctest -R "ssa_opaque_join|control_flow_ast|analysis_depth|floating_atomic_semantics|stack_analysis|memory_phi_semantics|tail_call_ir|interprocedural_memory_effects|interprocedural_prototypes"
100% tests passed out of 9

$ ctest -R "floating_atomic_semantics|optimization_soundness_c|ssa_opaque_join"
100% tests passed out of 3

$ python3 tools/mint_verify_support_matrix.py
Support matrix: 48 target tuples, 528 operation cells                   # exit 0
```

Whole-suite attempt (`ctest -j4`): 109 of 111 run before the two
`interprocedural_*_session` cases were abandoned after an hour; every test except
`production_upstream_elf64_{aarch64,x86_64}` passed. Re-run on their own, both
session cases pass in 7 s — the hour was machine contention, not a regression. The
only remaining full-suite failures are those two, and they fail because
`corpus/upstream/manifest.json` is not checked out in this build directory.

### Shared build directory

`build/hosttest` is built by several agents in this wave. Two artefacts of that
had to be corrected before the runs above counted, and are recorded so a re-run
can tell them apart from a real regression: a stale object compiled against the
previous `OpInfo` size, and a test binary started while another agent's link had
temporarily removed `libmint_engine.dylib`.

## Limits

- The memory-folding checks (2, 3) exercise `ir/memory_analysis.cpp`, which is
  another task's file this wave and still carries its own barrier test naming
  `kIntrinsic`. They pass, and they are the pair the task asks for, but they would
  not fail if only the descriptor regressed — only checks 1, 5 and 6 depend on
  the row.
- A removed load or division may also have faulted: `mayTrap` is recorded but no
  pass consumes it, because no exception model exists yet (CORE-03/CORE-07).
- FP status flags are not in the row; FP/SIMD arithmetic is `kNone` everywhere.
- No emitted pseudo-C changed except where a fold that should have been blocked
  now is; the suites that assert Pseudo-C (control flow AST, tail calls, atomics,
  memory phi, interprocedural memory) pass unchanged.
