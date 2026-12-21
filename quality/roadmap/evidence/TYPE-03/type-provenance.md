# TYPE-03 evidence

Task: priority and provenance for type facts (roadmap §5.2). Owner `roadmap_b_type_03`.
Design was completed in an earlier session; this note records the proof and the documentation.

## Change under test

* `app/src/main/cpp/mint/types/type_provenance.h|.cpp` — ranked fact store. Fixed precedence
  user 0 < supported debug 1 < analysis 2 < caveated debug 3 < caveated analysis 4 < heuristic 5
  < caveated heuristic 6. Losers are kept, same-precedence disagreement is a reported tie.
* `app/src/main/cpp/mint/types/data_type_manager.h|.cpp` — definitions derived from facts
  (`reconcile`), `define`/`propose`/`note`/`erase`/`restampProvenance`/`caveatProvenance`/
  `mergeLibrary`, library format version 2 with rank records and version 1 kept for legacy
  projects, provenance rendered by `renderDefinitions()`.
* `app/src/main/cpp/mint/analysis/program.h|.cpp` — `setImportedTypes(types, stale)` labels and
  caveats imported facts; `validate()` merges the user library by rank instead of by text.
* `app/src/main/cpp/mint/debug_session.cpp` — unsupported debug encodings and `partial` metadata
  are recorded with caveats instead of being dropped.
* `app/src/main/cpp/mint/external_debug_session.cpp` — an unverified/partial external object is
  marked stale.
* Docs: `docs/production/type-provenance.md`.

## Tests added

`app/hosttest/types_main.cpp` (provenance block, 53 new checks, suite total 171):

* user over a debug fact: user layout resolves, debug value and rank stay retrievable, conflict
  reported, both lines rendered with their ranks;
* stale debug loses to analysis evidence, keeps the debug label plus its caveat, and no fact line
  is rendered as a heuristic;
* a supported debug fact still beats analysis evidence;
* two same-rank analysis facts are a tie (`tied`, "equal rank and different value") and the
  insertion-order winner keeps the library usable;
* heuristic is rendered as a heuristic and loses to analysis;
* unsupported debug encoding keeps its label and caveat, invents no layout, does not become a
  heuristic;
* version 2 roundtrip keeps the winner, the suppressed rank, the caveat and the tie; a plain user
  library still serializes as version 1; erase drops the name and its facts; a subject may not
  contain `=`; only an unsupported debug fact may have an empty expression.

`app/hosttest/program_platform_main.cpp` (`typeProvenanceRetention`):

* imported debug library (supported fact + unsupported encoding) persists through
  `editAnnotation(0, "type-library", ...)`;
* `defineType` override wins, both facts kept, conflict and caveat in `typesText()`, no guessed
  layout for the unsupported name;
* the rank records and both values appear in `exportJsonText()` `userAnnotations`;
* a reopened session still resolves the user layout, still renders the conflict and the caveat,
  and the C header follows the winner;
* undoing the override returns the suppressed debug layout instead of an empty library.

Commands and results (all in the existing ASan+UBSan host build,
`build/hosttest`, `MINT_HOST_SANITIZE=ON`, runtime linked as
`libclang_rt.asan_osx_dynamic.dylib`):

```
cmake --build build/hosttest --target mint_types_test mint_program_platform_test -j4
./build/hosttest/mint_types_test
  types/demangle checks: 171 passed
./build/hosttest/mint_program_platform_test
  Program/Session/type/data/function/patch/reopen/export integration tests passed
```

Wider subsystem set, same sanitizer build:

```
cd build/hosttest && ctest -R "^(types|program_platform|program_recovery|program_cache|type_recovery_semantics|interprocedural_type_evidence|interprocedural_type_session|platform_extensions|dwarf|pdb_omap_mapping|external_debug)$"
  100% tests passed out of 11
cd build/hosttest && ctest -R "^(headless_batch|headless_script|headless_summary)$"
  100% tests passed out of 3
```

## Classification of unrelated reds

`ctest -E "corpus|integration|device|jni|fuzz|mirror|native_compiler"` is 37/79 red on this
busy tree. Every failing suite is owned by a task still in progress and none is a type, Program
or headless suite:

* `CodeAnalyzer::prepareState` stack-buffer-overflow (`code_analyzer_state.cpp:131`) — ABI-02 /
  discovery work: `arm_neon_semantics`, `arm_vfp_semantics`, `native_isa`, `loader_depth`,
  `function_origin`, `function_origin_probe`, `indirect_flow`, `control_flow_ast`,
  `analysis_depth`, `aapcs_aggregate_storage`, `floating_atomic_semantics`, ...
* `ExceptionMetadataReport` constructor overflow (`exception_metadata.h:47`) — DBGDATA-05:
  `unwind`, `big_endian_exceptions`, `real_exception_metadata`, `big_endian`, `pe32`.
* CFG/IR exception-edge churn ("blocks cover 0 of 8 instructions", tail IR verification, `Program::Reference`
  move-assign) — DBGDATA-05 / tail-call work: `stack_analysis`, `tail_call_*`, `x86_tail_calls`,
  `x86_pic_switch`, `version_tracking`, `ssa_opaque_join`, `memory_phi_semantics`,
  `interprocedural_*memory`, `feature_demo`, `lua`, `assembler`, `plugin_sdk`,
  `architecture_sdk`, `security_open_contract` (binary not rebuilt), `production_upstream_*`
  (external inputs).

## Not done in this run

* No `docs/production/support-matrix.json` cell. `tools/mint_verify_support_matrix.py` requires
  `used_capabilities == capabilities.keys()`, so a new capability needs an entry in every profile
  `operations` map plus `OPERATIONS`/`PRODUCTION_GROUPS` in the verifier. Follow-up for the matrix
  owner.
