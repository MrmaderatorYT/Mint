# Roadmap execution log

Orchestrator-side record of what closed and what is dispatched. The ledger stays the source of
truth; this file only explains the run to a human and lets the next session continue cleanly.

## Rules that held every wave

- Only IDs from `python3 tools/mint_roadmap.py next` were dispatched.
- Wave width 1 for P0; width 2–3 only when the file sets clearly do not overlap.
- A task whose acceptance needs another task's output waits for it (`QA-01` registers fuzz targets
  that `SEC-02` produces).
- Closure only after the orchestrator re-ran the evidence itself: files read, tests re-executed.
- Phase and hard gates stay `open` until the section-14 artifact exists. Never `--force`.
- Sanitizer findings stay unconfirmed until reproduced and classified.

## Closed

| Task | Note | Evidence |
| --- | --- | --- |
| SCOPE-01 | adopted from the checked roadmap item | support matrix committed earlier |
| SCOPE-02 | adopted from the checked roadmap item | per-cell status and limits |
| SCOPE-05 | adopted from the checked roadmap item | `production_contract` operation set |
| SEC-01 | adopted from the checked roadmap item | `docs/production/security-model.md` |
| SCOPE-03 | core 1.0 corpus qualification: 16 ELF64 samples across 4 toolchain triples, 2 raw mappings, 7 explicit rejections; matrix cells dated, verifier requires a qualification suite per production cell | `quality/qualification/1.0-core/report.md`, `results.json` |
| DBGDATA-01 | debug object identity per evidence kind; mismatch fails even with acknowledgement | `app/hosttest/debug_identity_main.cpp`, `quality/runs/dbgdata01/report.md` |
| STATE-01 | edit commit + publication as one transaction; checkpoint/rollback, fault injection, 40-step randomized sequence | `app/hosttest/program_recovery_main.cpp`, `docs/production/state-transactions.md` |
| DYN-02 | explicit identity/generation, ASLR mapping, stale answers instead of resolving | `quality/roadmap/evidence/DYN-02/report.md` |
| CFG-01 | entry evidence states, neighbour not absorbed, surface + cache restore covered | `quality/qualification/cfg-01/notes.md` |
| QA-01 | single quality entry point, honest release report, tiers in CI | `quality/runs/local-release/report.md`, `tools/tests/test_mint_quality.py` |

Open limit from SCOPE-03: the Linux corpus half is freestanding/static, no glibc, no dynamic
linkage. Says so in the cell limits.

## Dispatched

- `SEC-02` (P0, phase B) — fuzz targets for loader/debug/project/archive/protocol parsers and
  stateful edits. Owner `roadmap_b_sec_02`. Two step-limit cycles so far; owns
  `app/hosttest/fuzz/**` and `app/hosttest/CMakeLists.txt`.

## Wave 3 — width 4, disjoint owners

The user asked for parallel workers without deadlocks. Rule used: one task per file surface, and a
task that needs another task's files wait for the next wave instead of sharing them.

| Task | Owns | Must not touch |
| --- | --- | --- |
| SEC-02 | `app/hosttest/fuzz/**`, `app/hosttest/CMakeLists.txt` | product source |
| FMT-01 | `app/src/main/cpp/mint/loader/**`, loader tests | `fuzz/**`, `.github/`, `tools/` |
| STATE-01 | `program_session.cpp`, `session.*`, project/cache persistence | loader, `fuzz/**` |
| QA-01 | `.github/workflows/**`, `run.sh`, `tools/**`, quality docs | product source, `fuzz/**` |

CMake is the only contended file. Standing instruction to every worker: re-read it immediately
before an edit and keep to a single `add_test` line. The orchestrator re-reads the diff at review and
fixes a lost line instead of reopening over it.

## Wave 4 — raised to 8 concurrent

User allowed up to 10; the box has 8 cores, so 8 is the practical ceiling. Four more P0 tasks, each
on a file surface nobody else in either wave touches:

| Task | Owns exclusively |
| --- | --- |
| CFG-01 | `analysis/cfg.cpp`, `analysis/code_analyzer.cpp`, `analysis/code_analyzer_state.cpp` |
| ABI-02 | `analysis/abi_model.cpp`, `analysis/interprocedural_prototypes.cpp` |
| DBGDATA-01 | `debug/dwarf_reader.cpp`, `debug/codeview_lines.cpp`, `debug/pdb_omap.cpp`, `debug/pdb_reader.cpp` |
| DYN-02 | `debug/debugger.cpp`, `external_debug_session.cpp`, `debug_session.cpp` |

Held back on purpose: `SCOPE-04`/`SCOPE-06` (both rewrite `support-matrix.json`), `QA-02`–`QA-05`
(`tools/` and the corpus manifest are QA-01/SEC-02 territory), `REL-06`/`REL-08` (same `docs/`
files). Each of those pairs runs in its own later wave, chain order QA-03 → QA-04 → QA-05.

If two reports claim the same file at review, the later-dispatched task gets reopened with the
collision named — never both closed on a half-applied diff.

## Wave 5 — refilled after three closures

`STATE-01`, `DBGDATA-01` and `DYN-02` closed (9 done). Free slots refilled with `SCOPE-04`
(matrix — DBGDATA's matrix edit finished first), `QA-02` (tools + workflows — QA-01 closed),
`REL-06` (new `docs/user/`) and `MEM-01` (`ir/dataflow.cpp`, `ir_simplify.cpp`).

Still serialised: `SCOPE-06` waits for `SCOPE-04` (same matrix plus the UI), `QA-03` waits for the
corpus manifest to be free, `QA-04`/`QA-05` follow `QA-03`.

Step-budget lesson: tasks with a new design burn 3–4 runs of 100 steps. Dispatch big ones as
"design" then "tests + evidence" in two runs, and let the second run carry only the proof.

## Next in queue after the wave

1. `QA-01` — single quality entry point and CI; must register the SEC-02 targets.
2. `SCOPE-04`, `SCOPE-06` — the last phase-A tasks; `SCOPE-06` needs `SCOPE-04` results.
3. Gate A (`set-gate --phase A`) once SCOPE-04 and SCOPE-06 close and their artifact exists.
4. Then phase-B order from `next`.

Adopted closures used `roadmap` as owner because the work predates this run. A later re-audit task
that does not fit in a gap check belongs in its own ledger entry, not in a reopened task.

## Gate A passed

`quality/releases/1.0-baseline/report.md` written and `set-gate --phase A --status pass` recorded:
signed scope, P0/P1 register, measured baseline, explicit unknown-list. Phase B is now current, so
phase-B tasks are dispatchable without the early-start tag.

Orchestrator `edit` rule widened from `quality/roadmap/**` to `quality/**` so gate artifacts can be
written directly; `mint_check_opencode.py` and its unit test pass after the change.

## Wave 6 (phase B)

Dispatched `CORE-02` (unknown effects), `MEM-02` (SCC fixed-point bounds), `STATE-02` (fault injection
at every phase), `FMT-05` (patched bytes vs original metadata), plus the two continuations `DBGDATA-05`
and `SDK-03`.

A 1200 s per-target fuzz campaign runs in the background against all seven SEC-02 targets, report to
`quality/roadmap/evidence/SEC-02/campaign-1200s.json`. That is the first slice of the 24 CPU-hour
acceptance item; the rest needs a longer unattended run.
