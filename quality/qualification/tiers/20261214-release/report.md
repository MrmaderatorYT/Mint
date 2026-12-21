# Mint quality report · release profile

- Verdict: **FAIL**
- Report: `20261214-release`
- Captured: 2026-12-14T01:56:04Z
- Source revision: `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` on `master`, **dirty** (5486 changed paths)
- Engine identity: `1975244b89937b29d4bbd0647490e259a45fa355079c4bbf83b62afc8e439c7c`
- Engine identity source: sha256 over app/src/main/cpp/mint and third_party/capstone
- Built engine identity: `52ad732993ea95bf3779581f93dbffa3a8970aaf72add44a5ff0e5125c763d5d`
- Tiers: pr, nightly, release
- Budget: 17100 s wall clock, 279.78 s used
- Levels: 9, worst-case timeout sum 16500 s

A revision alone does not identify behaviour: the engine identity covers the analysis sources, and every toolchain below is part of the run identity. Skipped, timed-out and missing-toolchain levels are not passes. Compare two rows only when revision and engine identity match.

## Identity notes

- engine identity differs from the built header in build/abi-02/generated/mint_analysis_engine_id.h; the build tree predates the current sources

## Toolchains

| Tool | Version | Path |
| --- | --- | --- |
| adb | Android Debug Bridge version 1.0.41 | `/Users/dmytoparkhomenko/Library/Android/sdk/platform-tools/adb` |
| bash | GNU bash, version 3.2.57(1)-release (arm64-apple-darwin24) | `/bin/bash` |
| clang | Apple clang version 17.0.0 (clang-1700.0.13.5) | `/usr/bin/clang` |
| cmake | cmake version 4.4.4 | `/opt/homebrew/bin/cmake` |
| git | git version 2.39.5 (Apple Git-154) | `/usr/bin/git` |
| java | openjdk 25.0.4.1 2026-08-18 | `/usr/bin/java` |
| python3 | Python 3.9.6 | `/usr/bin/python3` |

Platform: darwin arm64, Python 3.9.6

## Platforms

Declared run platforms. `on-host` gates only where the platform is the current host; `always` gates everywhere. An uncovered gated platform fails the run.

| Platform | Host | Gate | Status | Exercised by |
| --- | --- | --- | --- | --- |
| `macos-arm64-host` | darwin arm64 | on-host | **covered** | ledger, archive, corpus, fuzz |
| `linux-x86_64-ci` | linux x86_64 | on-host | **off-host** | ledger, archive, corpus, fuzz |
| `android-arm64-device` | linux darwin any | never | **unexercised** | - |
| `windows-x86_64-host` | win32 AMD64 x86_64 | never | **off-host** | - |

## Levels

| Level | Tier | Required | Status | Duration | Timeout | Covers | Log |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| `ledger` | pr | yes | **pass** | 14.63 s | 900 s | 4 classes | [log](quality/qualification/tiers/20261214-release/logs/ledger.log) |
| `host-acceptance` | pr | yes | **fail** | 70.27 s | 1800 s | 7 classes | [log](quality/qualification/tiers/20261214-release/logs/host-acceptance.log) |
| `engine-probe` | nightly | yes | **skip** | 0.0 s | 1200 s | 2 classes | [log](quality/qualification/tiers/20261214-release/logs/engine-probe.log) |
| `feature` | nightly | yes | **skip** | 0.0 s | 1200 s | 1 classes | [log](quality/qualification/tiers/20261214-release/logs/feature.log) |
| `jni` | release | yes | **skip** | 0.0 s | 1800 s | 2 classes | [log](quality/qualification/tiers/20261214-release/logs/jni.log) |
| `archive` | release | yes | **pass** | 36.9 s | 1800 s | 2 classes | [log](quality/qualification/tiers/20261214-release/logs/archive.log) |
| `corpus` | nightly | yes | **pass** | 14.64 s | 2400 s | 1 classes | [log](quality/qualification/tiers/20261214-release/logs/corpus.log) |
| `fuzz` | nightly | yes | **pass** | 49.3 s | 1800 s | 1 classes | [log](quality/qualification/tiers/20261214-release/logs/fuzz.log) |
| `device` | release | yes | **fail** | 94.02 s | 3600 s | 2 classes | [log](quality/qualification/tiers/20261214-release/logs/device.log) |

### `host-acceptance` — fail

Required host gates: sanitized state suite with compiler fixtures, headless and semantic ELF64 CTest selection, release-metadata guard, support-matrix verifier.

- Reason: exit 2

```text
lls[0].complete(),"complete() is exactly the known lattice value");
      |                                ^
<repo>/app/hosttest/interprocedural_memory_main.cpp:256:82: error: called object type 'bool' is not a function or function pointer
  256 |     require((m.calls[0].state!=MemorySummaryState::kUnknown)==m.calls[0].complete(),"complete() is exactly the known lattice value");
      |                                                               ~~~~~~~~~~~~~~~~~~~^
<repo>/app/hosttest/interprocedural_memory_main.cpp:261:57: error: no member named 'reason' in 'mint::MemoryCallEffect'
  261 |     require(m.matches(f)&&analyze(f,functions).calls[0].reason==MemorySummaryReason::kUnrootedWrite,"the sidecar stays bound to its snapshot while recomputation against the edited body widens");
      |                           ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~ ^
<repo>/app/hosttest/interprocedural_memory_main.cpp:261:65: error: use of undeclared identifier 'MemorySummaryReason'
  261 |     require(m.matches(f)&&analyze(f,functions).calls[0].reason==MemorySummaryReason::kUnrootedWrite,"the sidecar stays bound to its snapshot while recomputation against the edited body widens");
      |                                                                 ^
fatal error: too many errors emitted, stopping now [-ferror-limit=]
20 errors generated.
make[3]: *** [CMakeFiles/mint_interprocedural_memory_tests.dir/interprocedural_memory_main.cpp.o] Error 1
make[2]: *** [CMakeFiles/mint_interprocedural_memory_tests.dir/all] Error 2
make[2]: *** Waiting for unfinished jobs....
[ 94%] Linking CXX executable mint_indirect_flow_test
[ 94%] Built target mint_indirect_flow_test
[ 94%] Linking CXX executable mint_interprocedural_session_test
[ 94%] Built target mint_interprocedural_session_test
[ 97%] Linking CXX executable mint_interprocedural_types_test
[ 97%] Built target mint_interprocedural_types_test
make[1]: *** [CMakeFiles/mint_state_tests.dir/rule] Error 2
make: *** [mint_state_tests] Error 2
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
 target mint_state_tests
Test project <repo>/build/quality/device
      Start 70: x86_tail_call_compiler_corpus
      Start 57: x86_tail_calls
      Start 68: x86_pic_switch_compiler_corpus
      Start 56: x86_pic_switch
 1/15 Test #56: x86_pic_switch ......................   Passed    5.33 sec
      Start 61: interprocedural_type_session
 2/15 Test #68: x86_pic_switch_compiler_corpus ......   Passed    5.40 sec
      Start 54: interprocedural_memory_effects
 3/15 Test #57: x86_tail_calls ......................   Passed    5.81 sec
      Start 53: interprocedural_session_memory
 4/15 Test #70: x86_tail_call_compiler_corpus .......   Passed    6.16 sec
      Start 18: program_cache
 5/15 Test #53: interprocedural_session_memory ......   Passed    1.63 sec
      Start 19: program_recovery
 6/15 Test #54: interprocedural_memory_effects ......   Passed    2.47 sec
      Start 17: program_platform
 7/15 Test #18: program_cache .......................   Passed    1.79 sec
      Start 55: interprocedural_type_evidence
 8/15 Test #17: program_platform ....................   Passed    0.37 sec
      Start 31: indirect_flow
 9/15 Test #55: interprocedural_type_evidence .......   Passed    0.33 sec
      Start 69: x86_pic_switch_copy_elided_corpus
10/15 Test #31: indirect_flow .......................   Passed    0.23 sec
      Start 58: tail_call_state
11/15 Test #69: x86_pic_switch_copy_elided_corpus ...   Passed    0.21 sec
      Start 76: function_origin_probe
12/15 Test #58: tail_call_state .....................   Passed    0.15 sec
13/15 Test #76: function_origin_probe ...............   Passed    0.16 sec
14/15 Test #61: interprocedural_type_session ........   Passed    3.73 sec
15/15 Test #19: program_recovery ....................   Passed    1.72 sec

100% tests passed out of 15

Label Time Summary:
prod003    =  35.48 sec*proc (15 tests)

Total Test time (real) =   9.23 sec
adb: no devices/emulators found
Expected the first instrumentation process to die after saving.
```

## Sanitizer and fuzz artefacts

- `host-acceptance`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/qualification/tiers/20261214-release/logs/host-acceptance.log)
- `engine-probe`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/qualification/tiers/20261214-release/logs/engine-probe.log)
- `feature`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/qualification/tiers/20261214-release/logs/feature.log)
- `corpus`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/qualification/tiers/20261214-release/logs/corpus.log)
- `fuzz`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/qualification/tiers/20261214-release/logs/fuzz.log)
- `device`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/qualification/tiers/20261214-release/logs/device.log)

| Artefact | Bytes | Copy |
| --- | ---: | --- |
| `build/hosttest/fuzz.log` | 85 | [copy](quality/qualification/tiers/20261214-release/artefacts/fuzz/fuzz.log) |
| `build/quality/device/Testing/Temporary/LastTest.log` | 161783 | [copy](quality/qualification/tiers/20261214-release/artefacts/device/LastTest.log) |

## Device evidence

No device artifact supplied (`--device-evidence`). Device journeys are unproven for this run.

## Performance comparison

No probe samples supplied (`--performance`, optionally with `--performance-baseline`).

## Uncovered scenario classes

Corpus size is not semantic coverage. These classes have no passing evidence in this run.

| Class | Reason |
| --- | --- |
| `state-edit-undo-redo` | host-acceptance: exit 2 |
| `cache-corruption-recovery` | host-acceptance: exit 2 |
| `resource-limit-faults` | host-acceptance: exit 2 |
| `headless-outcome-contract` | host-acceptance: exit 2 |
| `elf64-semantic-oracles` | host-acceptance: exit 2 |
| `support-matrix-completeness` | host-acceptance: exit 2 |
| `release-metadata-guard` | host-acceptance: exit 2 |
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

## Uncovered platforms

Every declared platform that no passing level exercised. A gated platform here fails the run; an off-host platform is a known limit of the machine, not of the tree.

| Platform | Status | Gated | Reason |
| --- | --- | --- | --- |
| `linux-x86_64-ci` | **off-host** | no | needs linux x86_64; this run is darwin arm64 (targeted by ledger, archive, corpus, fuzz) |
| `android-arm64-device` | **unexercised** | no | no passing level claimed this platform |
| `windows-x86_64-host` | **off-host** | no | needs win32 AMD64 x86_64; this run is darwin arm64 |

## Path hygiene

Logs are committed next to the report, so absolute host prefixes are rewritten: `/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint` → `<repo>`, `/var/folders/y9/fqz0qqpn2qxb527vs1w642lc0000gn/T` → `<tmp>`, `/Users/dmytoparkhomenko` → `<home>`.

74 path occurrence(s) were replaced across 9 log file(s). Relative paths inside command output are left untouched.

## Retention

This report is kept until a `prune` pass removes it: `--older-than 30` days, never the newest 5 reports, and never a pinned report. This report is **pinned**.

```sh
python3 tools/mint_quality.py prune --report-root quality/qualification/tiers
```

## Reproduce

```sh
python3 tools/mint_quality.py run --profile release --report-root quality/qualification/tiers
```
