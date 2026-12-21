# Mint quality report · pr profile

- Verdict: **FAIL**
- Report: `phase-b-fixes-2026-12-16`
- Captured: 2026-12-16T12:33:34Z
- Source revision: `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` on `master`, **dirty** (498 changed paths)
- Engine identity: `7d6b1e9370bff04edfb851e26a483b2c7ca65ddf1f1a06196a967b9f6026af10`
- Engine identity source: sha256 over app/src/main/cpp/mint and third_party/capstone
- Built engine identity: `72f37f8a2b652691e9e0062b60274bb0d719410915fbc236da997aa905e5e1f0`
- Tiers: pr
- Budget: 3000 s wall clock, 723.23 s used
- Levels: 2, worst-case timeout sum 2700 s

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

## Platforms

Declared run platforms. `on-host` gates only where the platform is the current host; `always` gates everywhere. An uncovered gated platform fails the run.

| Platform | Host | Gate | Status | Exercised by |
| --- | --- | --- | --- | --- |
| `macos-arm64-host` | darwin arm64 | on-host | **covered** | ledger |
| `linux-x86_64-ci` | linux x86_64 | on-host | **off-host** | ledger |
| `android-arm64-device` | linux darwin any | never | **unexercised** | - |
| `windows-x86_64-host` | win32 AMD64 x86_64 | never | **off-host** | - |

## Levels

| Level | Tier | Required | Status | Duration | Timeout | Covers | Log |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| `ledger` | pr | yes | **pass** | 55.5 s | 900 s | 4 classes | [log](quality/runs/phase-b-fixes-2026-12-16/logs/ledger.log) |
| `host-acceptance` | pr | yes | **fail** | 667.38 s | 1800 s | 8 classes | [log](quality/runs/phase-b-fixes-2026-12-16/logs/host-acceptance.log) |

### `host-acceptance` — fail

Required host gates: sanitized state suite with compiler fixtures, the seeded stateful Program schedule, headless and semantic ELF64 CTest selection, release-metadata guard, support-matrix verifier.

- Reason: exit 8

```text
ect_flow
 4/19 Test  #22: program_state .......................   Passed    4.66 sec
      Start  58: interprocedural_session_memory
 5/19 Test  #34: indirect_flow .......................   Passed    0.91 sec
      Start  59: interprocedural_memory_effects
 6/19 Test  #21: program_migration ...................   Passed    5.59 sec
      Start  60: interprocedural_type_evidence
 7/19 Test  #60: interprocedural_type_evidence .......   Passed    0.76 sec
      Start  61: x86_pic_switch
 8/19 Test  #58: interprocedural_session_memory ......   Passed    3.67 sec
      Start  62: x86_tail_calls
 9/19 Test  #59: interprocedural_memory_effects ......   Passed    8.84 sec
      Start  63: tail_call_state
10/19 Test  #61: x86_pic_switch ......................   Passed    7.77 sec
      Start  66: interprocedural_type_session
11/19 Test  #63: tail_call_state .....................   Passed    0.92 sec
      Start  73: x86_pic_switch_compiler_corpus
12/19 Test  #62: x86_tail_calls ......................   Passed   14.55 sec
      Start  74: x86_pic_switch_copy_elided_corpus
13/19 Test  #74: x86_pic_switch_copy_elided_corpus ...   Passed    3.48 sec
      Start  75: x86_tail_call_compiler_corpus
14/19 Test  #73: x86_pic_switch_compiler_corpus ......   Passed   15.89 sec
      Start  86: function_origin_probe
15/19 Test  #66: interprocedural_type_session ........   Passed   16.58 sec
      Start 109: program_migration_debug
16/19 Test  #86: function_origin_probe ...............   Passed    1.90 sec
17/19 Test #109: program_migration_debug .............   Passed    4.42 sec
18/19 Test  #18: program_cache .......................   Passed   40.24 sec
19/19 Test  #75: x86_tail_call_compiler_corpus .......   Passed    9.54 sec

95% tests passed, 1 tests failed out of 19

Label Time Summary:
prod003    = 156.96 sec*proc (19 tests)

Total Test time (real) =  40.56 sec

The following tests FAILED:
	 20 - invalidation (Failed)                             prod003
Errors while running CTest
```

## Sanitizer and fuzz artefacts

- `host-acceptance`: `ASAN_OPTIONS=halt_on_error=1`, `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, log [here](quality/runs/phase-b-fixes-2026-12-16/logs/host-acceptance.log)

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
| `stateful-program-schedule` | host-acceptance: exit 8 |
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
| `linux-x86_64-ci` | **off-host** | no | needs linux x86_64; this run is darwin arm64 (targeted by ledger) |
| `android-arm64-device` | **unexercised** | no | no passing level claimed this platform |
| `windows-x86_64-host` | **off-host** | no | needs win32 AMD64 x86_64; this run is darwin arm64 |

## Path hygiene

Logs are committed next to the report, so absolute host prefixes are rewritten: `/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint` → `<repo>`, `/var/folders/y9/fqz0qqpn2qxb527vs1w642lc0000gn/T` → `<tmp>`, `/Users/dmytoparkhomenko` → `<home>`.

173 path occurrence(s) were replaced across 2 log file(s). Relative paths inside command output are left untouched.

## Retention

This report is kept until a `prune` pass removes it: `--older-than 30` days, never the newest 5 reports.

```sh
python3 tools/mint_quality.py prune --report-root quality/runs
```

## Reproduce

```sh
python3 tools/mint_quality.py run --profile pr --report-root quality/runs
```
