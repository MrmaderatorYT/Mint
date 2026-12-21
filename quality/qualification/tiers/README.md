# Tier reports

One report per tier, from the same source revision and engine identity, written by
`tools/mint_quality.py` on a local macOS arm64 host on 2026-12-14. They show the split is real:
different profiles, different levels, different budgets, and an uncovered-platform table that names
the platforms this machine cannot cover instead of dropping them.

Common identity: revision `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` (dirty worktree, engine identity
`72c96081f223313e2c46afa5d0d927b489ae636b99d64e02181cfba01cfcca64`).

| Report | Tier | Budget | Used | Verdict | What it proves |
| --- | --- | --- | ---: | --- | --- |
| [`20261214-static`](20261214-static/report.md) | pr subset, no compiler | 1200 s | 12.5 s | pass | A fast tier finishes far inside its ceiling and the ledger level covers the host platform. |
| [`20261214-nightly`](20261214-nightly/report.md) | nightly | 7200 s | 56.6 s | fail | The nightly tier is its own profile, every level is sanitized, the fuzz artefact is kept, and the missing NDK toolchain skips are red. |
| [`20261214-release`](20261214-release/report.md) | pr + nightly + release | 17100 s | 279.8 s | fail | The release profile requires all nine levels, is pinned against pruning, and still lists every platform. |

## Uncovered platforms in these reports

`linux-x86_64-ci` and `windows-x86_64-host` are `off-host` on this machine and `android-arm64-device`
is `unexercised` with `gate: never`. None of them vanished, and none of them was counted as covered
even though every level targets the Linux runner. `macos-arm64-host` is the only platform the host
can cover, and only the levels that passed cover it.

## Why the nightly and release runs are red on this host

- `MINT_QUALITY_NDK_LIB` is unset, so `engine-probe`, `feature` and `jni` skip with
  `unset input: MINT_QUALITY_NDK_LIB`. A required skip is a failure by design.
- `host-acceptance` fails while another task's analysis transition is in flight in the worktree: the
  first run died at link time on `DecompileReport::note`, the second at compile time on
  `MemorySummaryReason`.
- `device` fails: an emulator is listed by `adb devices` but the instrumentation package is not
  installed for this tree.

None of those three are defects of the entry point; they are the reason the report exists.

## Budget headroom

Every run used a small fraction of its budget (12.5 s of 1200, 56.6 s of 7200, 279.8 s of 17100).
A level that overruns is clamped to the time left and becomes a `timed out` failure; the levels
behind an exhausted budget are recorded as `fail`, not omitted.
