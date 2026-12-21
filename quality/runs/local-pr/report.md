# Mint quality report · pr profile

- Verdict: **FAIL**
- Report: `local-pr`
- Captured: 2026-12-14T01:21:55Z
- Source revision: `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` on `master`, **dirty** (184 changed paths)
- Engine identity: `71bb2929863cb4db52bbd725f993958caa96e81d5c4fc9f917732ec6ba0cc256`
- Engine identity source: sha256 over app/src/main/cpp/mint and third_party/capstone
- Built engine identity: `4a5a4a73e8bde16e26bb30ee0161b5d1164fb948681c4da4b0065367d8b4b952`

A revision alone does not identify behaviour: the engine identity covers the analysis sources, and every toolchain below is part of the run identity. Skipped, timed-out and missing-toolchain levels are not passes. Compare two rows only when revision and engine identity match.

## Identity notes

- engine identity differs from the built header in build/blk-07/generated/mint_analysis_engine_id.h; the build tree predates the current sources

## Toolchains

| Tool | Version | Path |
| --- | --- | --- |
| clang | Homebrew clang version 23.1.7 | `/opt/homebrew/opt/llvm/bin/clang` |
| cmake | cmake version 4.4.4 | `/opt/homebrew/bin/cmake` |
| git | git version 2.39.5 (Apple Git-154) | `/usr/bin/git` |
| java | openjdk 17.0.20.1 2026-08-18 | `/opt/homebrew/opt/openjdk@17/bin/java` |
| python3 | Python 3.15.2 | `/opt/homebrew/bin/python3` |

Platform: darwin arm64, Python 3.15.2

## Levels

| Level | Required | Status | Duration | Covers | Log |
| --- | --- | --- | ---: | --- | --- |
| `ledger` | yes | **pass** | 11.35 s | 3 classes | [log](quality/runs/local-pr/logs/ledger.log) |
| `host-acceptance` | yes | **fail** | 34.0 s | 7 classes | [log](quality/runs/local-pr/logs/host-acceptance.log) |

### `host-acceptance` — fail

Required host gates: sanitized state suite with compiler fixtures, headless and semantic ELF64 CTest selection, release-metadata guard, support-matrix verifier.

- Reason: exit 8

```text
ndaries
I/MintCore: analysis: 3 functions, 7 instructions, 3 blocks, 0 edges, 0 incomplete
I/MintCore: seeded 1 analysis roots, 1 function boundaries
I/MintCore: seeded 1 analysis roots, 1 function boundaries
I/MintCore: analysis: 3 functions, 7 instructions, 3 blocks, 0 edges, 0 incomplete
FAIL: unchanged-flow arithmetic patch uses incremental update (mode=full functions=3 reason=affected function no longer decodes
Derived references: lazy / not built; groups updated=3
)
Program cache contracts: 1961 checks, 6 failures

      Start 55: x86_pic_switch
 5/15 Test #54: interprocedural_type_evidence .......   Passed    0.23 sec
      Start 56: x86_tail_calls
 6/15 Test #52: interprocedural_session_memory ......   Passed    1.47 sec
      Start 57: tail_call_state
 7/15 Test #53: interprocedural_memory_effects ......   Passed    1.44 sec
      Start 60: interprocedural_type_session
 8/15 Test #57: tail_call_state .....................   Passed    0.12 sec
      Start 67: x86_pic_switch_compiler_corpus
 9/15 Test #55: x86_pic_switch ......................   Passed    2.98 sec
      Start 68: x86_pic_switch_copy_elided_corpus
10/15 Test #68: x86_pic_switch_copy_elided_corpus ...   Passed    0.16 sec
      Start 69: x86_tail_call_compiler_corpus
11/15 Test #56: x86_tail_calls ......................   Passed    3.38 sec
      Start 75: function_origin_probe
12/15 Test #75: function_origin_probe ...............   Passed    0.14 sec
13/15 Test #60: interprocedural_type_session ........   Passed    2.67 sec
14/15 Test #67: x86_pic_switch_compiler_corpus ......   Passed    2.81 sec
15/15 Test #69: x86_tail_call_compiler_corpus .......   Passed    2.31 sec

87% tests passed, 2 tests failed out of 15

Label Time Summary:
prod003    =  19.13 sec*proc (15 tests)

Total Test time (real) =   5.95 sec

The following tests FAILED:
	 18 - program_cache (Failed)                            prod003
	 19 - program_recovery (Failed)                         prod003
Errors while running CTest
```

## Sanitizer and fuzz artefacts

- `host-acceptance`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/runs/local-pr/logs/host-acceptance.log)

| Artefact | Bytes | Copy |
| --- | ---: | --- |
| none recorded | | |

## Device evidence

No device artifact supplied (`--device-evidence`). Device journeys are unproven for this run.

## Performance comparison

No probe samples supplied (`--performance`, optionally with `--performance-baseline`).

## Uncovered scenario classes

Corpus size is not semantic coverage. These classes have no passing evidence in this run.

| Class | Reason |
| --- | --- |
| `state-edit-undo-redo` | host-acceptance: exit 8 |
| `cache-corruption-recovery` | host-acceptance: exit 8 |
| `resource-limit-faults` | host-acceptance: exit 8 |
| `headless-outcome-contract` | host-acceptance: exit 8 |
| `elf64-semantic-oracles` | host-acceptance: exit 8 |
| `support-matrix-completeness` | host-acceptance: exit 8 |
| `release-metadata-guard` | host-acceptance: exit 8 |
| `sanitizer-real-binary-load` | engine-probe: not in this profile |
| `function-origin-tally` | engine-probe: not in this profile |
| `feature-contracts` | feature: not in this profile |
| `jni-marshalling` | jni: not in this profile |
| `platform-jni-loopback` | jni: not in this profile |
| `external-dwarf-pdb-import` | archive: not in this profile |
| `project-archive-restore` | archive: not in this profile |
| `native-compiler-corpus` | corpus: not in this profile |
| `elf-header-mutation-robustness` | fuzz: not in this profile |
| `android-instrumentation` | device: not in this profile |
| `device-process-recovery` | device: not in this profile |
| `performance-comparison` | no performance evidence supplied (--performance) |
| `performance-regression-threshold` | no performance evidence supplied (--performance) |
| `coverage-guided-campaigns` | The entry point runs a bounded mutation smoke (300); the 24 CPU-hour campaigns per parser group stay with SEC-02 and the nightly split. |
| `stateful-fuzz-sequences` | Stateful parser sequences exist as an opt-in driver target and need a longer run than a release gate. |
| `x86-64-android-runtime` | Host CI runs the x86_64 app ABI only when a device is attached; the emulator matrix is QA-08. |
| `upgrade-from-supported-release` | Needs an installed previous supported app version and a matching signing identity; owned by REL-04. |
| `signed-release-artifact` | tools/mint_release.py build/verify runs against a tag outside this entry point; the report only covers its metadata guard. |
| `minified-release-build` | REL-03 needs an actual minified, resource-shrunk build; this entry point builds Debug host binaries. |
| `windows-arm64-abi` | Modelled as experimental; no Windows ARM64 corpus in this run. |
| `multi-device-matrix` | One attached device at most; the declared reference device matrix is not replayed here. |
| `soak-endurance` | No multi-hour endurance run; the longest level is the corpus suite. |
| `memory-pressure-on-device` | Needs an injected memory-pressure profile on device, not a host suite. |
| `corpus-quota-programs` | The entry point proves coverage, not the 200-program quota of QA-04. |
| `big-endian-stock-ndk-recipe` | BLK-04: the generated GNU-compressed big-endian fixture still needs a workaround with the stock NDK. |

## Reproduce

```sh
python3 tools/mint_quality.py run --profile pr --report-root quality/runs
```
