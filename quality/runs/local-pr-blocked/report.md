# Mint quality report · pr profile

- Verdict: **FAIL**
- Report: `local-pr`
- Captured: 2026-12-14T01:06:59Z
- Source revision: `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` on `master`, **dirty** (164 changed paths)
- Engine identity: `a8d5df394eee8706037893898c7f712be881ca30d5c68cc5d4f33fbd6a38b0ca`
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
| `ledger` | yes | **pass** | 45.6 s | 3 classes | [log](quality/runs/local-pr/logs/ledger.log) |
| `host-acceptance` | yes | **fail** | 53.15 s | 7 classes | [log](quality/runs/local-pr/logs/host-acceptance.log) |

### `host-acceptance` — fail

Required host gates: sanitized state suite with compiler fixtures, headless and semantic ELF64 CTest selection, release-metadata guard, support-matrix verifier.

- Reason: exit 2

```text
pus_files
[ 15%] Built target mint_lua
[ 32%] Built target capstone
[ 32%] Building CXX object CMakeFiles/mint_engine.dir/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/src/main/cpp/mint/analysis/abi_model.cpp.o
[ 32%] Building CXX object CMakeFiles/mint_engine.dir/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/src/main/cpp/mint/analysis/class_hierarchy.cpp.o
[ 32%] Building CXX object CMakeFiles/mint_engine.dir/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/src/main/cpp/mint/analysis/cfg.cpp.o
[ 32%] Building CXX object CMakeFiles/mint_engine.dir/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/src/main/cpp/mint/analysis/code_analyzer.cpp.o
In file included from /Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/src/main/cpp/mint/analysis/code_analyzer.cpp:1:
In file included from /Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/hosttest/../src/main/cpp/mint/analysis/code_analyzer.h:10:
/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/hosttest/../src/main/cpp/mint/analysis/cfg.h:51:56: error: use of undeclared identifier 'ResolvedIndirectJump'
   51 |                                      const std::vector<ResolvedIndirectJump>& resolvedIndirects,
      |                                                        ^
[ 35%] Building CXX object CMakeFiles/mint_engine.dir/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/src/main/cpp/mint/analysis/code_analyzer_state.cpp.o
[ 35%] Building CXX object CMakeFiles/mint_engine.dir/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/src/main/cpp/mint/analysis/code_map.cpp.o
1 error generated.
make[3]: *** [CMakeFiles/mint_engine.dir/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/app/src/main/cpp/mint/analysis/code_analyzer.cpp.o] Error 1
make[3]: *** Waiting for unfinished jobs....
make[2]: *** [CMakeFiles/mint_engine.dir/all] Error 2
make[1]: *** [CMakeFiles/mint_state_tests.dir/rule] Error 2
make: *** [mint_state_tests] Error 2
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
| `state-edit-undo-redo` | host-acceptance: exit 2 |
| `cache-corruption-recovery` | host-acceptance: exit 2 |
| `resource-limit-faults` | host-acceptance: exit 2 |
| `headless-outcome-contract` | host-acceptance: exit 2 |
| `elf64-semantic-oracles` | host-acceptance: exit 2 |
| `support-matrix-completeness` | host-acceptance: exit 2 |
| `release-metadata-guard` | host-acceptance: exit 2 |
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
