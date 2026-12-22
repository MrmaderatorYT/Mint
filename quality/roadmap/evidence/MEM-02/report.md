# MEM-02 — bounded SCC fixed point for memory and type evidence

Outcome: the memory and type-evidence component solvers now publish deterministically under
any member iteration order, a disagreement between members is recorded instead of resolved,
and the bound that stops a component (round cap vs range cap vs depth cap) decides the reason
without being able to leak a partial result. Transactional publication and conservative caller
fallback are pinned by tests; the type solver already behaved transactionally and only needed
the same pins plus its offset-cap proof.

## Reproduced defect

The published reason of a failed memory component was the reason of the *first failing member
in Tarjan pop order*, and the loop `break`ed at that member. The same SCC shape therefore
reported a different diagnosis depending on which address a member happened to sit at.

Reproduced with the new mixed-failure case before the fix (`failures.front()` instead of the
aggregated reason, ASan+UBSan build):

```
DBGR 0,5      # escape member at 0x2000: first failing member is the budget sibling -> kBudget
              # (the escape member is never reached, and the mirrored layout reports 2)
```

after the fix both layouts publish `0,2`:

```
DBGR 0,2
DBGR 0,2
4655 interprocedural memory checks passed
```

## Change

`app/src/main/cpp/mint/ir/memory_analysis.cpp`

- `solveComponent` evaluates every member of a round even after a sibling failed and collects
  all member failures, so the round result no longer depends on the visit order.
- `worstReason` picks one reason by a fixed precedence (`kNoBody`, `kUnmodeledEffect`,
  `kReturnContract`, `kUnrootedWrite`, `kBudget`, `kNotConverged`), documented where it is
  defined and in the header contract. `kNotConverged` stays the default for the round cap.
- The range-cap trip (`> 64` published ranges) is now one of those collected failures instead
  of an immediate `break`, so it competes with the other member reasons deterministically.
- `overlaps` is computed once per published member (`overlapCount`): pairs of published ranges
  on the same root that overlap without being identical. Both ranges stay published, so the
  byte overlap is unchanged; only the disagreement becomes visible.
- `instantiate` carries `overlaps` and clears it on widening; `toText` prints it.

`app/src/main/cpp/mint/ir/memory_analysis.h`

- Contract text for bounds and determinism: round/range/body/depth limits, all-or-nothing
  publication, reason precedence, sorted-set union, and the "keep both ranges" rule.
- `MemoryCallEffect.overlaps` with its meaning.

`docs/production/memory-summary-contract.md`: new "Fixed point, bounds and determinism"
section and the MEM-02 evidence list.

`app/src/main/cpp/mint/analysis/interprocedural_prototypes.cpp` was read but not changed: its
whole-graph round loop iterates a sorted map and only reports one aggregate `converged` flag, so
it has no per-component order dependence to fix.

No decompiled text moved: `c_emitter` is untouched, `toText` is not part of the emitted C, and
the new field is additive. Corpus and semantics suites were re-run and their output did not move
(see below).

## Tests

`app/hosttest/interprocedural_memory_main.cpp`, new `boundedFixedPoint`, runs on all seven host
architectures (+1430 checks, 3414 -> 4844):

- the same SCC laid out twice with the member roles swapped publishes an identical state,
  reason, write set, overlap count and caller outcome — for a mixed failure, a conflicting
  union, an identical-range union and a clean component (the negative/adversary case);
- a mixed failing component publishes `kUnknown(kUnrootedWrite)` with an empty write set,
  widens the caller, keeps `escapedCalls` and reports the same reason from both members;
- range exhaustion (`kBudget`) publishes nothing, keeps a nested caller unknown;
- one new offset per round stops at the round cap with `kNotConverged` (x86 reaches the range
  cap first because its return slot doubles the growth — asserted as such) and publishes
  nothing; two offsets per round stop at the range cap with `kBudget`;
- fifteen nested bodies still converge inside the depth budget, a seventeen-deep chain degrades
  to an unknown barrier without recursing;
- a same-root width disagreement keeps both ranges, `overlaps == 1`, both kill the shared caller
  byte and the disjoint byte survives; identical ranges deduplicate with `overlaps == 0`;
- two different callees disagreeing on one byte each keep their effect and kill the byte.

`app/hosttest/interprocedural_types_main.cpp`, new `sccFixedPoint` (+65 checks, 205 -> 270):

- a width conflict between two members is recorded once with its provenance, is not a budget
  failure, and does not depend on the member order;
- a disjoint union converges to one layout in both orders;
- an offset that keeps growing stops at the offset cap: `interproceduralLimited`, no layout, no
  provisional call binding, identical verdict in both orders;
- a stable component still converges with `maxIterations = 3`, so the cap is a bound and not a
  fixed truncation.

Commands (ASan+UBSan host build, `MINT_HOST_SANITIZE=ON`, no sanitizer report):

- `cmake --build build/hosttest -j8` — clean, no warnings from the changed files
- `./build/hosttest/mint_interprocedural_memory_tests` — 4844 checks passed
- `./build/hosttest/mint_interprocedural_types_test` — 270 checks passed
- `./build/hosttest/mint_memory_phi_tests` — 387 checks passed
- `ctest --test-dir build/hosttest -R "memory_phi|interprocedural|type_recovery|tail_call|ssa|control_flow|types_"` — 14/14 passed
- full `ctest --test-dir build/hosttest -j8` — 101/110; the 9 failures were re-checked with the
  fix reverted (`failures.front()`) and reproduce identically, so none is from this change:
  `program_recovery` and `real_exception_metadata` (other lanes), `production_upstream_elf64_*`
  (missing `corpus/upstream/manifest.json`), and `production_elf64_corpus`,
  `determinism_compiler_corpus`, `scope04_macho32_x86_32_corpus`, `program_platform`,
  `determinism` (transient `Library not loaded: libmint_engine.dylib` while another task
  relinked the shared engine; all five passed on rerun).

## Limits

- The reason precedence is a policy, not a proof: a component that fails for two reasons reports
  the higher-ranked one and the other cause is only visible by re-reading the bodies.
- The type solver still reports one `limited` flag, so it cannot say which member hit which cap;
  only the memory side has named reasons.
- The x86 return-slot model still makes every recursive SCC non-convergent; conflict and union
  evidence on x86 therefore comes from call-site pairs and single bodies, not from a published
  component.
- Depth and cache pruning pick the bodies they give up by discovery order, so a truncated
  component reports `kBudget` but not which edge was cut.
- Behaviour on a real corpus is unchanged (no new facts); this task only made the existing
  bounds, determinism and fallbacks explicit and tested.


## Lead review and current-tree rerun · 2026-12-22

Lead review of `solveComponent`/`worstReason` found no defect; no code changed.
Rerun: `mint_interprocedural_memory_tests` 4844 checks, `mint_interprocedural_types_test` 272 checks; all pass.
`program_recovery` and `real_exception_metadata`, listed above as failing in other lanes, now pass.

Full host ctest on this tree (ASan+UBSan): 115/117. The two failures, `production_upstream_elf64_{aarch64,x86_64}`,
need the unfetched upstream corpus manifest and failed identically before these edits.
Per-test list: `quality/roadmap/evidence/FMT-05/ctest-2026-12-22.log`. JNI suite: 270 checks, 0 failures.
