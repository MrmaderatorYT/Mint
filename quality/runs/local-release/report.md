# Mint quality report · release profile

- Verdict: **FAIL**
- Report: `local-release`
- Captured: 2026-12-14T01:35:12Z
- Source revision: `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` on `master`, **dirty** (189 changed paths)
- Engine identity: `71bb2929863cb4db52bbd725f993958caa96e81d5c4fc9f917732ec6ba0cc256`
- Engine identity source: sha256 over app/src/main/cpp/mint and third_party/capstone
- Built engine identity: `4a5a4a73e8bde16e26bb30ee0161b5d1164fb948681c4da4b0065367d8b4b952`

A revision alone does not identify behaviour: the engine identity covers the analysis sources, and every toolchain below is part of the run identity. Skipped, timed-out and missing-toolchain levels are not passes. Compare two rows only when revision and engine identity match.

## Identity notes

- engine identity differs from the built header in build/blk-07/generated/mint_analysis_engine_id.h; the build tree predates the current sources

## Toolchains

| Tool | Version | Path |
| --- | --- | --- |
| adb | Android Debug Bridge version 1.0.41 | `/Users/dmytoparkhomenko/Library/Android/sdk/platform-tools/adb` |
| clang | Homebrew clang version 23.1.7 | `/opt/homebrew/opt/llvm/bin/clang` |
| cmake | cmake version 4.4.4 | `/opt/homebrew/bin/cmake` |
| git | git version 2.39.5 (Apple Git-154) | `/usr/bin/git` |
| java | openjdk 17.0.20.1 2026-08-18 | `/opt/homebrew/opt/openjdk@17/bin/java` |
| python3 | Python 3.15.2 | `/opt/homebrew/bin/python3` |

Platform: darwin arm64, Python 3.15.2

## Levels

| Level | Required | Status | Duration | Covers | Log |
| --- | --- | --- | ---: | --- | --- |
| `ledger` | yes | **pass** | 7.91 s | 3 classes | [log](quality/runs/local-release/logs/ledger.log) |
| `host-acceptance` | yes | **fail** | 371.46 s | 7 classes | [log](quality/runs/local-release/logs/host-acceptance.log) |
| `engine-probe` | yes | **skip** | 0.0 s | 2 classes | [log](quality/runs/local-release/logs/engine-probe.log) |
| `feature` | yes | **skip** | 0.0 s | 1 classes | [log](quality/runs/local-release/logs/feature.log) |
| `jni` | yes | **skip** | 0.0 s | 2 classes | [log](quality/runs/local-release/logs/jni.log) |
| `archive` | yes | **pass** | 54.52 s | 2 classes | [log](quality/runs/local-release/logs/archive.log) |
| `corpus` | yes | **pass** | 19.06 s | 1 classes | [log](quality/runs/local-release/logs/corpus.log) |
| `fuzz` | yes | **pass** | 43.43 s | 1 classes | [log](quality/runs/local-release/logs/fuzz.log) |
| `device` | no | **fail** | 98.42 s | 2 classes | [log](quality/runs/local-release/logs/device.log) |

### `host-acceptance` — fail

Required host gates: sanitized state suite with compiler fixtures, headless and semantic ELF64 CTest selection, release-metadata guard, support-matrix verifier.

- Reason: exit 8

```text
..........   Passed    0.21 sec
      Start 36: platform_extensions
 5/14 Test #36: platform_extensions ..................   Passed    0.19 sec
      Start 61: elf64_semantics_aarch64
 6/14 Test #61: elf64_semantics_aarch64 ..............   Passed    2.06 sec
      Start 62: elf64_production_semantics_aarch64
 7/14 Test #62: elf64_production_semantics_aarch64 ...   Passed    3.21 sec
      Start 63: elf64_reproducibility_aarch64
 8/14 Test #63: elf64_reproducibility_aarch64 ........***Failed    2.80 sec
aarch64: workspace-demo-aarch64-debug.elf: expected restored analysis and JSON export
Format: ELF64 | arm64 | revision 1
Data byte order: little-endian
mode=full functions=17 reason=full native discovery
Derived references: lazy / not built; groups updated=0
cache not used: bad-format: analysis snapshot: function reachability/callees/completeness mismatch
0	seg1 [0x0, 0x760) r-- | file-backed 1888 / 1888 bytes
4760	seg2 [0x4760, 0x4920) r-x | file-backed 448 / 448 bytes
8920	seg3 [0x8920, 0x9000) rw- | file-backed 448 / 1760 bytes

      Start 64: elf64_semantics_x86_64
 9/14 Test #64: elf64_semantics_x86_64 ...............   Passed    1.85 sec
      Start 65: elf64_production_semantics_x86_64
10/14 Test #65: elf64_production_semantics_x86_64 ....   Passed    5.21 sec
      Start 66: elf64_reproducibility_x86_64
11/14 Test #66: elf64_reproducibility_x86_64 .........   Passed    9.41 sec
      Start 74: production_elf64_corpus
12/14 Test #74: production_elf64_corpus ..............   Passed   96.49 sec
      Start 88: feature_demo
13/14 Test #88: feature_demo .........................   Passed    0.24 sec
      Start 89: headless_script
14/14 Test #89: headless_script ......................   Passed    1.12 sec

93% tests passed, 1 tests failed out of 14

Label Time Summary:
prod004    =  24.55 sec*proc (6 tests)

Total Test time (real) = 147.63 sec

The following tests FAILED:
	 63 - elf64_reproducibility_aarch64 (Failed)            prod004
Errors while running CTest
```

### `engine-probe` — skip

Sanitized probe over a real NDK library with the function-origin tally oracle.

- Reason: unset input: MINT_QUALITY_NDK_LIB

### `feature` — skip

Feature contract suite and the real-library pass on the same binary.

- Reason: unset input: MINT_QUALITY_NDK_LIB

### `jni` — skip

JNI marshalling driven from a real JVM, including the platform loopback probe.

- Reason: unset input: MINT_QUALITY_NDK_LIB

### `device` — fail

Android instrumentation and process-recovery journeys on an attached device or emulator.

- Reason: exit 1

```text
oparkhomenko/Documents/CyberCraftStudio/Mint/build/quality/device
      Start 17: program_platform
      Start 18: program_cache
      Start 19: program_recovery
      Start 31: indirect_flow
 1/15 Test #31: indirect_flow .......................   Passed    0.27 sec
      Start 53: interprocedural_session_memory
 2/15 Test #17: program_platform ....................   Passed    0.34 sec
      Start 54: interprocedural_memory_effects
 3/15 Test #19: program_recovery ....................   Passed    1.74 sec
      Start 55: interprocedural_type_evidence
 4/15 Test #18: program_cache .......................   Passed    1.87 sec
      Start 56: x86_pic_switch
 5/15 Test #53: interprocedural_session_memory ......   Passed    1.64 sec
      Start 57: x86_tail_calls
 6/15 Test #55: interprocedural_type_evidence .......   Passed    0.26 sec
      Start 58: tail_call_state
 7/15 Test #54: interprocedural_memory_effects ......   Passed    1.71 sec
      Start 61: interprocedural_type_session
 8/15 Test #58: tail_call_state .....................   Passed    0.13 sec
      Start 68: x86_pic_switch_compiler_corpus
 9/15 Test #61: interprocedural_type_session ........   Passed    3.21 sec
      Start 69: x86_pic_switch_copy_elided_corpus
10/15 Test #56: x86_pic_switch ......................   Passed    3.39 sec
      Start 70: x86_tail_call_compiler_corpus
11/15 Test #69: x86_pic_switch_copy_elided_corpus ...   Passed    0.17 sec
      Start 76: function_origin_probe
12/15 Test #68: x86_pic_switch_compiler_corpus ......   Passed    3.36 sec
13/15 Test #76: function_origin_probe ...............   Passed    0.15 sec
14/15 Test #57: x86_tail_calls ......................   Passed    3.95 sec
15/15 Test #70: x86_tail_call_compiler_corpus .......   Passed    3.11 sec

100% tests passed out of 15

Label Time Summary:
prod003    =  25.30 sec*proc (15 tests)

Total Test time (real) =   8.38 sec
adb: no devices/emulators found
Expected the first instrumentation process to die after saving.
```

## Sanitizer and fuzz artefacts

- `host-acceptance`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/runs/local-release/logs/host-acceptance.log)
- `engine-probe`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/runs/local-release/logs/engine-probe.log)
- `feature`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/runs/local-release/logs/feature.log)
- `corpus`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/runs/local-release/logs/corpus.log)
- `fuzz`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/runs/local-release/logs/fuzz.log)
- `device`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/runs/local-release/logs/device.log)

| Artefact | Bytes | Copy |
| --- | ---: | --- |
| `build/quality/device/Testing/Temporary/LastTest.log` | 161499 | [copy](quality/runs/local-release/artefacts/device/LastTest.log) |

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
| `sanitizer-real-binary-load` | engine-probe: unset input: MINT_QUALITY_NDK_LIB |
| `function-origin-tally` | engine-probe: unset input: MINT_QUALITY_NDK_LIB |
| `feature-contracts` | feature: unset input: MINT_QUALITY_NDK_LIB |
| `jni-marshalling` | jni: unset input: MINT_QUALITY_NDK_LIB |
| `platform-jni-loopback` | jni: unset input: MINT_QUALITY_NDK_LIB |
| `android-instrumentation` | device: exit 1 |
| `device-process-recovery` | device: exit 1 |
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
python3 tools/mint_quality.py run --profile release --report-root quality/runs
```
