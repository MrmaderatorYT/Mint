# PERF-02 · Physical measurements, partial

[All 20 observations per case](tablet.csv) were recorded on SM-T720, Android 15 API 35, arm64-v8a, build BP1A.250505.005 11b124b69c, MemTotal 3,735,364 KiB. USB power, 100% charge and thermal status 0 throughout the two endpoint readings. Battery temperature changed from 22.1 to 22.0 °C. One warm-up per series was excluded. The workspace and cancellation columns are independent trials.

The test APK used the local 0.9 Preview worktree based on 86c8648 before the subsequent cache, search and pressure changes, optimized native debug, package com.ccs.mint.prod006test. App SHA-256 was cae1a68a7b125e49fec3c94b8135ce89c2ccd70c5b2b92574fac0d1010895ab8 and runner SHA-256 was 69f7423df073ab69f9f6058b46d6489ff89d64bd629d6a7a4e83c18a40161a01.

| Operation | p95 in ms | Maximum in ms |
| --- | ---: | ---: |
| Cold import through workspace readiness | 96.22 | 97.89 |
| First decompilation | 5.14 | 5.59 |
| Reopen with restored analysis | 13.23 | 13.37 |
| Cancellation to UI state | 1.02 | 1.27 |
| Cancellation to idle worker | 11.81 | 12.19 |

The [manifest](../../../performance/phase-d.json) identifies workspace-demo-aarch64-debug, 9,432 bytes at 0x4848. All fresh and restored runs agreed on 16 functions, 102 instructions and pseudo-C digest. Cancellation used the AArch64 NDK library at progress 10. The 25 ms PSS sampling interval can miss short peaks.

Reproduce using tools/mint_android_performance.py with --mode measure --entry 4848 and --mode cancel --cancel-progress 10 respectively, first with --repeat 1 then --repeat 20. This covers the ViewModel and serial worker. A production claim still needs the final artifact, stage-specific CPU, memory, temporary storage, JNI and UI traces, the remaining workloads, API matrix and sustained mixed use.
