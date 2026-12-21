# CORE-05 evidence — provenance classes, proof bounds, conflict reasons

Owner `roadmap_b_core_05`. Scope kept to the type-provenance store, its session/headless
entry point, and one memory negative fixture. No analysis behaviour was changed outside the
provenance data model.

## What was built

Origin classes are now separate and ordered, and the proof bound is attached to the fact instead of
being re-guessed by each reader:

- ranks `user declaration` > `supported debug fact` > `analysis evidence` > `runtime observation` >
  `heuristic suggestion`, with the existing caveat demotion between them
- `TypeProofBound` (`proven` / `sampled` / `suggestive`) derived from rank + caveats;
  `TypeProvenanceFact::bound()` and `TypeProvenance::proven(subject)`
- a conflict records a machine `TypeProvenanceReason` (`kOutranked`, `kCaveated`, `kEqualRank`)
- per-fact `confidence` (0..100) and `dependencies` (8 × 96 bytes, sorted, deduplicated, additive on a
  repeated identical fact); confidence is rendered and persisted and is absent from `precedence()`
  and `bound()`, so a certain guess never becomes a proof
- `Session::observeType(address, declaration, confidence)` records a sampled fact with dependency
  `run:<target generation>@<address>` through the ordinary `type-library` `editAnnotation`
  transaction, so it survives undo, redo, reopen and the JSON export
- `mint_headless observe-type <address> <confidence> <declaration>` as a non-test caller
- wire format `MINT_TYPES 3`: version 2 records plus optional `;c<confidence>` / `;d<deps>` segments;
  versions 1 and 2 still read, so existing projects keep loading

## Commands and results

| Command | Result |
| --- | --- |
| `cmake --build build/hosttest --target mint_types_test -j8` | builds clean |
| `./build/hosttest/mint_types_test` | `types/demangle checks: 219 passed` (48 new checks) |
| `cmake --build build/hosttest --target mint_program_platform_test -j8` | builds clean |
| `./build/hosttest/mint_program_platform_test` | `Program/Session/type/data/function/patch/reopen/export integration tests passed` |
| `cmake --build build/hosttest --target mint_interprocedural_memory_tests -j8` | builds clean |
| `./build/hosttest/mint_interprocedural_memory_tests` | `4844 interprocedural memory checks passed` |
| `cmake --build build/hosttest -j8` then `ctest -R 'types|program_platform|interprocedural'` in `build/hosttest` | 7/7 passed (types, program_platform, interprocedural_prototypes, interprocedural_session_memory, interprocedural_memory_effects, interprocedural_type_evidence, interprocedural_type_session) |
| `./build/hosttest/mint_headless <raw> --raw aarch64 0x1000 0x1000 --allow-edits --project P --script S` with `observe-type 0x1000 75 Probe=struct{tag:u32}` then `types` | writes `MINT_TYPES 3 8\nO;c75;drun:1@1000 Probe=struct{tag:u32}` and renders `runtime observation: Probe=struct{tag:u32} [sampled] confidence 75/100 depends on run:1@1000` |
| the same with confidence `150` | `mint_headless: script line 1: confidence must be 0..100` |

`interprocedural_memory_effects` failed once while `app/src/main/cpp/mint/ir/memory_analysis.cpp`
was being edited concurrently by CORE-04 (engine library older than the source); after a rebuild it
passed again in the same tree, so the failure was the build race, not the change.

## Tests added

`app/hosttest/types_main.cpp` (new labelled block):

- heuristic at confidence 100 loses to analysis evidence at confidence 0, and stays `suggestive`
  with `kOutranked` recorded; the winner is `proven` and the view prints the reason and the
  confidence that did not help
- a runtime observation is `sampled`, not proven, beats a heuristic, loses to analysis evidence with
  `kOutranked`, and keeps `run:3@0x4000`
- a caveat at equal rank records `kCaveated`; two proven facts that disagree record `kEqualRank` and
  turn `proven()` false while `bound()` stays a property of each fact
- a repeated identical fact merges dependencies sorted and deduplicated and keeps the higher
  confidence; a version 3 record roundtrips, while version 2 and version 1 records still parse
- negative validation: confidence 101, nine distinct dependencies, a 97-byte dependency, a
  comma inside a dependency, an out-of-range confidence in the wire format, and an empty `;d` list;
  every rejection leaves the library unchanged

`app/hosttest/program_platform_main.cpp` (`typeObservationProvenance`): the observation records
the live generation and address, is `sampled` and never a user declaration, is usable as a layout,
loses to analysis evidence with the reason retained, comes back through undo and stays through redo,
survives reopen with its confidence and dependency, and appears in the JSON export.

`app/hosttest/interprocedural_memory_main.cpp` (`staleFactRetention`): the fixture proves its own
fact with no call; a complete bounded callee write to a disjoint range keeps the fact and its
pre-call dependency; an unknown callee drops it and records `kNoBody`; a store after the barrier
proves it again and the dependency then names the post-barrier store.

## Remaining limits

- `DataTypeManager::propose()` (analysis evidence) still has no production consumer. Only the user,
  debug and observation producers are wired; TYPE-05 is expected to call `propose()` when an
  inferred layout is accepted.
- `Session::observeType()` is reachable from headless, Lua and plugins but the UI does not call it,
  and nothing turns a debugger memory read into an observation automatically.
- `bound()` is a property of the fact, not of a scope: `proven` means an argument exists for the
  scope the producer reasoned about, not that the layout holds for every access in the binary.
- The memory half of the acceptance criteria is argued on IR level only. Equivalence against an
  independent execution oracle for controlled fixtures belongs to CORE-04/CORE-03 and is not claimed
  here.
- Local variable types have one source (the user) and rank as user declarations; they carry no bound
  evidence yet.
