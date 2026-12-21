# Mint quality report · static profile

- Verdict: **PASS**
- Report: `20261214-static`
- Captured: 2026-12-14T01:39:13Z
- Source revision: `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` on `master`, **dirty** (2536 changed paths)
- Engine identity: `72c96081f223313e2c46afa5d0d927b489ae636b99d64e02181cfba01cfcca64`
- Engine identity source: sha256 over app/src/main/cpp/mint and third_party/capstone
- Built engine identity: `72f37f8a2b652691e9e0062b60274bb0d719410915fbc236da997aa905e5e1f0`
- Tiers: pr
- Budget: 1200 s wall clock, 12.46 s used
- Levels: 1, worst-case timeout sum 900 s

A revision alone does not identify behaviour: the engine identity covers the analysis sources, and every toolchain below is part of the run identity. Skipped, timed-out and missing-toolchain levels are not passes. Compare two rows only when revision and engine identity match.

## Identity notes

- engine identity differs from the built header in build/blk-07/generated/mint_analysis_engine_id.h; the build tree predates the current sources

## Toolchains

| Tool | Version | Path |
| --- | --- | --- |
| git | git version 2.39.5 (Apple Git-154) | `/usr/bin/git` |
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
| `ledger` | pr | yes | **pass** | 12.46 s | 900 s | 4 classes | [log](quality/qualification/tiers/20261214-static/logs/ledger.log) |

## Sanitizer and fuzz artefacts

No level ran under a sanitizer in this profile.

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
| `state-edit-undo-redo` | host-acceptance: not in this profile |
| `cache-corruption-recovery` | host-acceptance: not in this profile |
| `resource-limit-faults` | host-acceptance: not in this profile |
| `headless-outcome-contract` | host-acceptance: not in this profile |
| `elf64-semantic-oracles` | host-acceptance: not in this profile |
| `support-matrix-completeness` | host-acceptance: not in this profile |
| `release-metadata-guard` | host-acceptance: not in this profile |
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

## Uncovered platforms

Every declared platform that no passing level exercised. A gated platform here fails the run; an off-host platform is a known limit of the machine, not of the tree.

| Platform | Status | Gated | Reason |
| --- | --- | --- | --- |
| `linux-x86_64-ci` | **off-host** | no | needs linux x86_64; this run is darwin arm64 (targeted by ledger) |
| `android-arm64-device` | **unexercised** | no | no passing level claimed this platform |
| `windows-x86_64-host` | **off-host** | no | needs win32 AMD64 x86_64; this run is darwin arm64 |

## Path hygiene

Logs are committed next to the report, so absolute host prefixes are rewritten: `/Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint` → `<repo>`, `/var/folders/y9/fqz0qqpn2qxb527vs1w642lc0000gn/T` → `<tmp>`, `/Users/dmytoparkhomenko` → `<home>`.

0 path occurrence(s) were replaced across 1 log file(s). Relative paths inside command output are left untouched.

## Retention

This report is kept until a `prune` pass removes it: `--older-than 30` days, never the newest 5 reports.

```sh
python3 tools/mint_quality.py prune --report-root quality/qualification/tiers
```

## Reproduce

```sh
python3 tools/mint_quality.py run --profile static --report-root quality/qualification/tiers
```
