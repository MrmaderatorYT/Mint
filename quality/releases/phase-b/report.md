# Phase B gate — integrity and correctness · 2026-12-21

Roadmap section 14 exit criterion for B: no open known P0 in the base journeys;
edits/reopen/cache equivalence proven.

## Result

All 29 phase-B ledger tasks (CORE, STATE, SEC, QA-01/02/07/10) are closed with
evidence; `python3 tools/mint_roadmap.py verify` is green. The last three closed on
2026-12-21:

| Task | Evidence |
| --- | --- |
| QA-10 | [regressions](../../roadmap/evidence/QA-10-phase-b-regressions.md): CORE-01 `fieldBase` crash reproduced as a mixed-revision build, guarded by `tools/mint_build_guard.py`; PR profile [run once](../../runs/qa10-pr-gate-2026-12-21/report.md), pass |
| STATE-03 | [recovery](../../roadmap/evidence/STATE-03-recovery.md): real lmkd LOW_MEMORY kill and cold-start recovery on the current-tree APK |
| STATE-02 | [fault injection](../../roadmap/evidence/STATE-02/report.md): 17 device death points, 20 provider-fault tests, export transfer policy |

## Edits / reopen / cache equivalence

Proven by the host state suites (19/19 in the PR gate): randomized
edit/undo/redo/reopen compared to a cacheless clean analysis, the invalidation
suite, process-death cold starts comparing eight views to a full analysis, and on
device by STATE-03 (`LowMemoryKillDeviceTest`, `ProgramProcessDeathTest`).

## Open P0 in base journeys

None known in phase-B scope. The remaining open P0 items (ABI-05, FMT-05, CFG-03,
CFG-05, TYPE-06, MEM-02, MEM-05, DBGDATA-05, PERF-05, DYN-05, SDK-03, AUTO-02,
QA-06, REL-01, REL-03, REL-04) belong to phases C–E.

## Limits

- Device evidence is from the disposable Android 33 arm64 emulator only; no
  physical device was used.
- Builds are not bit-reproducible; each device run records the APK sha256 it used.
- `cmake --build` run directly and Gradle native builds are not covered by the build guard.
- Work is uncommitted on `master`; the gate refers to the working tree of 2026-12-21.
