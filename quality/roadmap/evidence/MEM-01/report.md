# MEM-01 — memory summary contract

Outcome: the interprocedural call-summary value is a documented lattice instead of an
implicit `bool complete` plus an empty-vector convention.

## Change

`app/src/main/cpp/mint/ir/memory_analysis.h`

- `MemorySummaryState {kUnknown, kClean, kWrites}`: bottom/entry `kUnknown`, a validated
  empty may-write set `kClean`, a validated non-empty set `kWrites`; `complete()` is exactly
  `state != kUnknown`.
- `MemorySummaryReason {kNone, kNoBody, kUnrootedWrite, kUnmodeledEffect, kReturnContract,
  kBudget, kNotConverged}` makes every widening explicit; `kNone` whenever the state is known.
- `MemoryCallEffect` carries `state` and `reason`; `writes` is meaningful only when known.
- `MemoryAnalysis.escapedCalls` and `.returnContractRejections` partition the barrier counter.
- The full contract (entry value, join, seed rule, may-writes, escapes, completeness, return
  behaviour, binding) is documented next to the type and in
  `docs/production/memory-summary-contract.md`.

`app/src/main/cpp/mint/ir/memory_analysis.cpp`

- `CallSummary` is the lattice value; `Approximant` is the unstated fixed-point seed, so an
  empty intermediate set is no longer representable as a published clean summary.
- `join` uses the set union only between known values; one unknown SCC member keeps the whole
  component `kUnknown` with the root cause and publishes no partial write set.
- Publication assigns `kClean`/`kWrites` only after a round revalidated the component against
  its own fixed point.
- Writes that cannot be rooted (callee-loaded pointer, computed pointer, forbidden input,
  out-of-range displacement) call the effect `kUnknown(kUnrootedWrite)` instead of dropping
  the range.
- The return contract stays at reachable `kReturn` only: a non-returning path keeps its
  writes but is not asked to restore preserved registers.
- The transfer function widens only on `kUnknown`, so `kClean` still keeps facts.
- `toText` prints state, reason and both counters.

No decompiled text moved: `c_emitter` was not touched and its memory comment keeps the same
counter values, so every emitted sample is byte-identical (`elf64_production_semantics_x86_64`,
`typesAndEmitter` and `production_elf64_corpus` outputs unchanged).

## Verification

`app/hosttest/interprocedural_memory_main.cpp`, new `summaryLattice`, adds 760 assertions
over all seven host architectures (+760 total; 42 of them from the snapshot/editing case), covering: clean leaf
state and reason, `join(clean,unknown)` in both SCC directions, the seed rule, distinct
unmodeled vs escaped reasons, escaped pointer arguments and escaped pointers to globals
keeping their ranges, an unrootable pointer widening, non-returning vs returning preserved
register paths, never-returning bodies, footprint budget and edit-driven widening. The suite
is the existing memory/effects harness, not a parallel one.

Commands (all green, ASan+UBSan build, `MINT_HOST_SANITIZE=ON`):

- `cmake --build build/hosttest -j8`
- `./build/hosttest/mint_interprocedural_memory_tests` → 3414 checks (baseline 2654)
- `./build/hosttest/mint_memory_phi_tests` → 387 checks
- `ctest --test-dir build/hosttest -R "memory_phi|interprocedural|type_recovery|tail_call|ssa"` → 13/13

Full `ctest -j8`: 85/90. The 5 failures were reproduced with the two source files reverted
and are not from this change: `headless_batch` (DEX/APK JSON export exit code),
`elf64_production_semantics_x86_64` (x86 shift-carry partial status, no call in that fixture),
`production_upstream_elf64_aarch64/x86_64` (missing `corpus/upstream/manifest.json`) and one
transient `library not loaded` during a concurrent relink that passed on rerun.

## Limits

- No new facts: `kClean` still says nothing about non-memory or unmodeled effects, and a
  pointer value written into summarized memory records the destination bytes only.
- x86 read-only bodies stay `kWrites` because of the implicit return-slot write, and unbounded
  return-slot growth in recursion stays `kNotConverged` (pre-existing, now named).
- The counters are only dumped by `MemoryAnalysis::toText`; the `c_emitter` comment still
  prints the four older counters because that file is owned by another task.
