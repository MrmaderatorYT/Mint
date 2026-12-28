# DYN-04 · Runtime type observations

## What the tests establish

The host build passed 3 of 3 selected CTest cases, `program_platform`, `types` and
`invalidation`. To reproduce in a configured host build, run

```sh
cmake --build build/fast -j2 --target mint_program_platform_test mint_types_test mint_invalidation_test
ctest --test-dir build/fast --output-on-failure -R '^(program_platform|types|invalidation)$'
```

* In `app/hosttest/program_platform_main.cpp`, `typeObservationProvenance` opens a local raw
  AArch64 fixture with an unresolved indirect branch and records a type through the disconnected
  `Session::observeType` entry point. It checks the session generation, address, recorded time,
  observed status, explicitly unknown PID and module, sampled rank and lower precedence than
  analysis evidence. The test covers undo, redo, project reopen and JSON export. The indirect
  site still has an incomplete, empty target set after recording and reopening.
* `observationScope` uses explicit local snapshot values. Two samples of the same declaration
  with distinct generations, times, processes and mapped image digests survive serialization
  separately. Repeating the first sample keeps the higher confidence. A merge beyond eight
  dependencies fails without partially updating the record.
* The offline range check accepts empty and adjacent changes. It rejects overlap from either
  side, overflow, a mismatching generation, PID or image, unavailable mapping, legacy records
  without identity and a timestamp outside the supported integer range. Stale mappings and
  arbitrary text cannot supply a module digest.

## Implementation and limits

`app/src/main/cpp/mint/program_session.cpp` records the caller's declaration using the metadata
formatter in `app/src/main/cpp/mint/types/runtime_observation.h`. The clock is local to Mint.
The module identity comes from the explicitly mapped image, when available.
`app/src/main/cpp/mint/types/type_provenance.cpp` preserves individual samples during insertion
and reload. See `docs/production/type-provenance.md` for field meanings.

This validation used no target, debugger connection or execution of the analyzed file.
The current interface has no general target-memory write operation or change notification.
`observationStillApplies` only evaluates an explicitly supplied change range and sample extent.
It has no production write-event caller. Historical records remain in the project. Automatic
invalidation on target writes and ingestion of observed indirect targets remain unverified.
The branch check establishes only that recording a type cannot promote the static result.
