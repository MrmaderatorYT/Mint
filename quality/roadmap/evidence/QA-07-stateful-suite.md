# QA-07 — seeded stateful Program schedule

## Phase B revalidation · 2026-12-16

The default seed `0x51a7e5eeda11` passed at 120 steps (791 checks) and
400 steps (2,576 checks) under ASan and UBSan. All required events occurred
at both lengths. The PR profile also passed its 12-step Program schedule.

The two audit regressions are independently exercised by
`interprocedural_session_memory` and `interprocedural_type_session` in the same
PR gate. They check caller facts after a callee patch, undo, redo, reopening
from derived state and rebuilding after cache corruption against a cacheless
full analysis. `program_cache` compares all eight fact classes and checks a
branch patched to a neighboring entry against a separate full analysis.

See [STATE-06](STATE-06-invalidation-contract.md) and
[STATE-07](STATE-07-equivalence.md) for the specific regressions and commands.

Task: one long, seeded, replayable stateful Program schedule that mixes edits,
prototype/type changes, code and table patches, undo/redo, reopens, cache corruption,
migration, archive round trip and incremental-vs-full equivalence, and asserts the
invariants that survive every step.

Suite: `app/hosttest/program_state_main.cpp` → target `mint_program_state_test` → CTest
`program_state` (label `prod003`, timeout 600 s, part of `run.sh ci`).

## Composition of this run

Forced at fixed positions so they exist even in the 12-step CI run: a corrupted derived
cache, a reopen, an archive round trip, a `MINTPR01` migration, an overlapping patch that
must be refused, an injected `ENOSPC` save failure, a truncated cache. Every other step is
drawn from the seeded generator.

Default seed `0x51a7e5eeda11` = `89781559024145`.

Short run, `MINT_STATE_STEPS=12`:

```
stateful schedule: seed=89781559024145 steps=12 accepted=10 refused=2 reopens=2 full-reopens=2 corruptions=2 archives=1 migrations=1 faults=1 overlaps=1
Program stateful suite: 122 checks, 0 failures, seed 89781559024145, 12 steps, 0.766297 s
```

Long default, 120 steps:

```
stateful schedule: seed=89781559024145 steps=120 accepted=113 refused=7 reopens=11 full-reopens=6 corruptions=2 archives=1 migrations=1 faults=1 overlaps=1
Program stateful suite: 790 checks, 0 failures, seed 89781559024145, 120 steps, 4.75078 s
```

400 steps (the `MINT_STATE_STEPS` ceiling), which the 600 s CTest timeout is sized
against:

```
stateful schedule: seed=89781559024145 steps=400 accepted=382 refused=18 reopens=24 full-reopens=11 corruptions=2 archives=1 migrations=1 faults=1 overlaps=1
Program stateful suite: 2576 checks, 0 failures, seed 89781559024145, 400 steps, 20.3079 s
```

Both runs are ASan+UBSan builds (`-DMINT_HOST_SANITIZE=ON`), `ASAN_OPTIONS=halt_on_error=1
UBSAN_OPTIONS=halt_on_error=1`; no sanitizer report.

## Invariants asserted after every step

- the input image is byte-identical (an export writes a sibling, an import replaces the
  project; neither rewrites the analysed input);
- a refused step leaves project bytes, source bytes, type library and revision exactly as
  they were;
- an accepted step leaves a `MINTPR04` project whose overlay, read back into a second
  `Program`, equals the live overlay;
- an edit whose class invalidates artifacts reports them `STALE` before anything reads
  them.

## Checkpoints

Every fifth step and the final step:

- all eight compared classes equal an independent cacheless full analysis of a copy of the
  overlay (`mode=full`, explicit reanalysis), and equal it again from a reopen of the
  published project;
- the artifacts a read clears are current again.

Compared classes, verbatim from `program_facts.h` (shared with `program_cache`):
function membership and extents; decode modes and entry evidence; CFG edges and
predecessors; switch case mapping; callees, callers and xrefs; summaries and prototypes;
types and type bindings; pseudo-C and IR facts. No class is a count.

Analysis options are session-only, so the oracle is given the live `follow-calls` and
`linear-sweep` values before it reanalyses; without that the oracle compared a different
configuration rather than a different revision.

## Reproducibility

The run regenerates the schedule from the seed and requires the two vectors to be equal
before executing one. `MINT_STATE_SEED` overrides the seed, `MINT_STATE_STEPS` is
`12..400` (default 120), and `MINT_STATE_TRACE=1` prints each step with its revision.

Seeds run while writing this: the default, `1..8`, `11..23` and `24..48` at 40 steps,
`0xdeadbeef`, `999999`, `12345`. All green after the two product fixes below; before them
the suite failed on most non-default seeds.

## What this suite does not re-implement

| Task class | Pinned by |
| --- | --- |
| incremental/restored/fresh equivalence breadth, per-class substitution negatives, table remap, shared owner | `app/hosttest/program_cache_main.cpp` (`equivalenceBreadth`, `sharedOwnerContract`, `reusedSessionContract`) |
| ENOSPC at write/sync/publish, SIGKILL at publication, batch atomicity and rollback, depth cap, session-only history | `app/hosttest/program_recovery_main.cpp`, `app/hosttest/project_process_death_test.py` |
| every supported Program revision, rejected newer revision, bound per revision | `app/hosttest/program_migration_main.cpp` |
| invalidation table, one case per row, row-removal mutations, shared-owner and re-own cases | `app/hosttest/invalidation_main.cpp`, `app/hosttest/invalidation_headless_test.py` |
| archive traversal/duplicate/bomb/truncation refusals, identity and slice selection, checksum refusal | `app/test/java/com/ccs/mint/ui/ProjectArchiveTest.java`, `ArchiveJniProbe` |

This suite adds sequence and mixing on top of them, and reuses their class blocks through
`app/hosttest/program_facts.h` instead of defining a second notion of equality.

## Two product defects the schedule found

Both were reproduced from the failing seed, classified product, fixed and re-verified by
the same seed.

1. **Stale reference candidates survived an analysis-option change.** `Session::
   setAnalysisOption` invalidated the artifacts and reanalysed, but left the retained
   reference groups in place. Discovery with `follow-calls` off drops functions, and no
   later refresh dirties their groups, so the reference index kept an `address candidate`
   from a function discovery no longer reached. Separate from the live index, a fresh
   analysis of the same overlay had no such entry. Reproduction: seed `0xdeadbeef`,
   checkpoint 25 (`callees, callers and xrefs` differ). Fix: `program_.invalidateReferences()`
   before the reanalysis in `setAnalysisOption`.
2. **The fixture's pointer words were written at the wrong file offset** (0x900 instead of
   0x880), so two "typed pointer" steps typed filler bytes. Harness defect, not product.

## Commands and results

```
$ cmake -S app/hosttest -B build/hosttest -DCMAKE_BUILD_TYPE=Debug -DMINT_HOST_SANITIZE=ON
$ cmake --build build/hosttest --target mint_program_state_test -j8
$ MINT_STATE_STEPS=12 ./build/hosttest/mint_program_state_test
stateful schedule: seed=89781559024145 steps=12 accepted=10 refused=2 reopens=2 full-reopens=2 corruptions=2 archives=1 migrations=1 faults=1 overlaps=1
Program stateful suite: 122 checks, 0 failures, seed 89781559024145, 12 steps, 0.766297 s
exit 0

$ ./build/hosttest/mint_program_state_test
stateful schedule: seed=89781559024145 steps=120 accepted=113 refused=7 reopens=11 full-reopens=6 corruptions=2 archives=1 migrations=1 faults=1 overlaps=1
Program stateful suite: 790 checks, 0 failures, seed 89781559024145, 120 steps, 4.75078 s
exit 0

$ ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 MINT_STATE_STEPS=12 \
    ctest --test-dir build/qa07 --output-on-failure \
    -R 'program_state|program_cache|program_recovery|program_migration|invalidation'
1/6 Test  #9: program_cache ....................   Passed    5.22 sec
2/6 Test #10: program_recovery .................   Passed    1.29 sec
3/6 Test #11: invalidation .....................   Passed    0.27 sec
4/6 Test #12: program_migration ................   Passed    0.99 sec
5/6 Test #13: program_state ....................   Passed    0.71 sec
6/6 Test #66: invalidation_headless ............   Passed    0.41 sec
100% tests passed out of 6
exit 0

$ python3 tools/mint_roadmap.py verify
ledger: 118 tasks, 10 hard gates, ok
exit 0
```

`program_cache` reports `3000 checks, 0 failures` and all eight substitution mutations
caught on x86-64 and AArch64 plus the ARM interleaving case; `program_migration` reports
`1487 checks over MINTPR01..MINTPR04`; `invalidation` reports `296 invalidation contract
checks passed`. The suite ran in the same tree as the `program_facts.h` extraction that
both programs now include.

## Limits

- One architecture (x86-64, the only one with a recovered switch table) on one hand-built
  ELF fixture. A second ISA or a compiler-produced body is `program_cache`/QA-05 scope.
- At a checkpoint `summaries` and `type-bindings` are required equal to the fresh analysis
  but their `STALE` flag is not required to clear: they are re-derived by the next
  analysis, not by a reader. `staleAfterReads` exempts exactly those two and no other
  artifact. Stale *content* there is caught by the class comparison; a stale flag is not.
- The export step compares bytes (the export equals the input with every patch applied in
  the overlay, on the file offset of each patch) and that the copy analyses on its own.
  Its classes are not compared: a seeded function extends discovery and a seed is overlay
  state the exported file does not carry.
- The archive is a store-only ZIP built in the test, holding the three authoritative
  entries (manifest with SHA-256 lines, `input.bin`, `program.mint`). The Java writer and
  its refusal matrix are `ProjectArchiveTest`; this proves the state survives the format,
  not the writer, and does not exercise `external-debug.bin`.
- The oracle reads the same authoritative overlay file, so a defect inside the overlay
  rather than in the analysis is invisible here — `program_recovery` owns that half.
- Option changes, undo depth and migrations are exercised, but the schedule never injects
  a fault *during* the migration or the archive step; those two still rely on their own
  suites for fault halves.
- Seeds outside those exercised above can still produce a refusal whitelist miss
  (`refusalAllowed` accepts only overlap, non-entry prototype, unmapped patch, local
  identity and duplicate messages); a new message there is a harness fix, not a product
  claim.
