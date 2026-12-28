# PERF-04 · Incremental edits and full discovery

The [transaction contract](../../../../docs/production/state-transactions.md#cancelling-a-structural-edit)
keeps the same rules for admitting an incremental change. A changed immediate can reuse the unaffected
functions. Shortening a body triggers full discovery with the diagnostic
`mode=full` and `reason=patched function flow topology changed`. A stop inside that fallback reports
`full fallback cancelled` with the reason. The worker retains the previous discovery result until the
last checkpoint, so rolling back a cancelled edit does not have to discover the previous program again.

## Functional evidence

Ten Release host tests passed. All inputs were local, test-owned data.

| CTest | What the test established |
| --- | --- |
| `program_cache` | 3,068 checks. Live, reopened and independently rediscovered revisions matched on AArch64, x86-64 and ARM. The oracle detects substitutions in membership, decode modes, CFG, switch mapping, calls and references, summaries, types, and pseudo-C or IR. Independent shared-owner checks passed for AArch64 and x86-64. |
| `program_state` | 790 checks over 120 steps with seed 89781559024145. The schedule accepted 113 changes and refused seven, with 11 reopens, six full reopens, two corruptions and one fault. |
| `invalidation` and `invalidation_headless` | 606 checks on which derived results survive each change. Disabling invalidation makes the headless test expose stale renderings. |
| `x86_pic_switch` and `arm64_guarded_switch` | 453 and 5,507 checks on switch discovery and changes to indirect dependencies. |
| `program_platform` and `program_recovery` | Type, data and code edits, persistence, failed publication, undo and redo, cache rejection, project history and recovery. |
| `analysis_cancellation` | Stop before refresh, during finalization, during a fallback cache write, during history replay and immediately after cache rename. The previous revision, undo and redo depths, image and public analysis agree with the cacheless oracle. A renamed cache for an abandoned revision misses on reopen. Retry succeeds. A simulated failed overlay rollback reports an internal error and an unavailable analysis. |
| `edit_fallback` | A second thread requests cancellation after the full pass starts. The previous ready state and edit history survive. The same patch succeeds on retry and the next session restores its cache. |

The [host test](../../../../app/hosttest/analysis_cancellation_main.cpp) uses the real Session,
analysis, storage and cancellation paths. Test hooks hold a checkpoint while the caller requests Stop
or select a precise publication boundary. The large input is opt-in.

## Host timing

Release, macOS 15.8.3 arm64, Apple Clang 17.0.0, host sanitizers off. Each process generates 100
AArch64 functions. An entry calls 99 arithmetic leaves with a conditional every 100 instructions.
There are no relocations or debug sections. A changed immediate preserves topology, then an earlier
return shortens one leaf. The 400,000-byte input starts with 100,000 instructions, 1,900 blocks and
2,700 edges. The 4,000,000-byte input starts with 1,000,000 instructions, 19,900 blocks and 29,700
edges. Successful fallback discovers 99,002 and 990,002 instructions respectively.

One warm-up was excluded per size. Each row of the raw data represents a fresh process and project.
Cold covers raw open, attach, discovery and cache save. Incremental and fallback include the edit
transaction. Cancellation starts at the cross-thread request and ends after worker return, including
rollback. Warm uses a separate Session in that process and requires `mode=restored`. Times are
monotonic wall milliseconds. The p95 is observation 19 of 20 in sorted order.

| Operation | [100k](host-100k.csv) p95 | 100k max | [1M](host-1m.csv) p95 | 1M max |
| --- | ---: | ---: | ---: | ---: |
| Cold discovery | 197.73 | 221.92 | 4,627.45 | 10,193.30 |
| Incremental edit | 77.92 | 78.55 | 3,305.65 | 3,768.47 |
| Stop until worker return | 1.57 | 2.07 | 6.25 | 20.41 |
| Full fallback on retry | 293.68 | 475.47 | 6,112.19 | 17,786.30 |
| Restored reopen | 157.08 | 160.62 | 9,804.82 | 10,877.20 |

The slowest 1M warm reopen exceeded the 10-second numerical target. This observation coincided with concurrent host builds. All observations are retained.

For consistent measurements both series used private copies of the same Release test and engine.
Their SHA-256 digests were `e393fbee3ff63dec478e8558e0c3e98606f4d8e5be7afa24bd736e0aebe7f39a`
and `4ae3a2492ce5c2919a01c8deeafc61d1bf53a0964123dd258f25e60c00742b2a` respectively.
The host also ran other builds. Treat these figures as diagnostics for the native transaction.
The [physical profile](../../../performance/phase-d.json) still requires the specified Android
devices, workloads and thermal conditions. These timings cover neither UI stop latency nor a
two-hour soak or the Android API matrix.

## Reproduction

Use a Release host tree with no concurrent rebuilds during the timing series. Standard output of
each profiling command contains one CSV row in the column order used by the linked files.

```sh
cmake -S app/hosttest -B build/fast -G Ninja -DCMAKE_BUILD_TYPE=Release -DMINT_HOST_SANITIZE=OFF
cmake --build build/fast -j 2 --target mint_headless mint_program_platform_test mint_program_cache_test \
  mint_program_recovery_test mint_invalidation_test mint_program_state_test mint_analysis_cancellation_test \
  mint_arm64_switch_test mint_x86_switch_test
ctest --test-dir build/fast -V -R '^(program_platform|program_cache|program_recovery|invalidation|program_state|analysis_cancellation|edit_fallback|x86_pic_switch|arm64_guarded_switch|invalidation_headless)$'
for mode in --profile-edits --profile-edits-large
do
  build/fast/mint_analysis_cancellation_test "$mode" >/dev/null || exit 1
  for run in $(seq 1 20)
  do
    build/fast/mint_analysis_cancellation_test "$mode" || exit 1
  done
done
```
