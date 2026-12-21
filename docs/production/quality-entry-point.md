# Quality entry point

[`tools/mint_quality.py`](../../tools/mint_quality.py) is the only supported way to claim a quality
result. It runs a declared profile of levels, writes one report for one source revision, and refuses
to present an unavailable toolchain or a skipped level as a pass.

The suites themselves did not change. What changed is that a run now has an identity, a tier, a
wall-clock budget, a per-level status and a place for the artefacts, so a release reviewer can tell
"77 tests passed" from "77 tests ran on this tree, in the tier that was supposed to run them".

## Three tiers

Work is split by how often it must run and how long it may take. A tier is a property of a level in
`quality/levels.json`; a profile declares which tiers it may run, which levels it requires and how
many seconds it may spend.

| Tier | Profile | Trigger | Budget | Job timeout | Levels |
| --- | --- | --- | ---: | ---: | --- |
| `pr` | `pr` | every push and pull request | 3000 s | 60 min | ledger, host acceptance |
| `nightly` | `nightly` | nightly schedule, or a manual nightly dispatch | 7200 s | 130 min | engine probe, feature, corpus, fuzz — all sanitized |
| `release` | `release` | `v*` tag, or a manual release dispatch | 17100 s | 300 min | the pr and nightly sets plus JNI, archive and device |

`static` is a compiler-free subset of `pr` for a machine without a C toolchain and for smoke-testing
the entry point itself.

The split is enforced, not documented: a `nightly` or `release` level may not be listed as required
in the `pr` profile, a profile may not run a level from a tier it does not declare, a profile that
declares the `nightly` tier must run at least one sanitized level, and every budget must cover the
longest level it runs. `validate` refuses all of that before a run starts.

### Budgets, timeouts and exhaustion

A profile budget is wall clock, measured from the first level. Each level timeout is clamped to the
time left, so one stuck level cannot overrun the budget. When the budget is spent, the levels behind
it are recorded as `fail` with `profile budget of N s exhausted before this level ran` — not as
skips, and not omitted. A timeout and an exhausted budget therefore both red the run.

Level timeouts may add up to more than the budget (a run is usually faster than its worst case).
`validate` prints a note for such a profile: the first timeout then consumes later levels, and the
report marks the run `overbooked`. CI jobs keep the job timeout above the budget so the entry point,
not the runner, reports the exhaustion.

## Uncovered platforms

Every platform the project claims is declared in `quality/levels.json` with the host it needs and
the toolchain it requires. Each run classifies all of them:

| Status | Meaning | Gated |
| --- | --- | --- |
| `covered` | a passing level ran on this host and listed the platform | — |
| `missing-toolchain` | host matches, the declared tools do not resolve | yes, when gated |
| `unexercised` | host and tools are fine and no passing level claimed it | yes, when gated |
| `off-host` | the platform is a different OS or architecture | only for `always` |

`on-host` platforms gate only where they are the current host, so a macOS laptop does not fail for
the absent Linux CI platform and Linux CI does not fail for macOS. `always` gates everywhere,
`never` is reported but never gates (the device and the unwired Windows host). The **Uncovered
platforms** table lists every platform that is not covered, with the reason and the gating flag, and
a gated one fails the run.

## Usage

```sh
python3 tools/mint_quality.py validate                       # check the manifest wiring
python3 tools/mint_quality.py run --profile static           # no compiler needed
python3 tools/mint_quality.py run --profile pr               # merge gate
python3 tools/mint_quality.py run --profile nightly          # corpus, sanitizers, fuzz
python3 tools/mint_quality.py run --profile release \
  --performance quality/performance/current.jsonl \
  --performance-baseline quality/performance/pixel-7a.jsonl \
  --device-evidence build/device/journey.log \
  --fail-on-gaps --pin
python3 tools/mint_quality.py prune --dry-run                # retention plan
```

Reports land in `quality/runs/<utc>-<revision>/` with `report.md`, `report.json`, `logs/` and copied
`artefacts/`. A run never overwrites an earlier report: the directory is refused when it already
exists, and an existing report is evidence even after the tree moves.

Release levels read `MINT_QUALITY_NDK_LIB`, the path to a real NDK library used as analysis input.
When it is unset, those levels skip with `unset input: MINT_QUALITY_NDK_LIB` instead of running
against a surprise default.

## Statuses and exit codes

| Status | Meaning | Required level | Optional level |
| --- | --- | --- | --- |
| `pass` | every command exited 0 | counts as passed | counts as passed |
| `fail` | non-zero exit, timeout or exhausted budget | run is red | run is red |
| `skip` | missing toolchain or unset input | run is red | gap, run stays green |

Exit codes: `0` no failure, no required skip and no uncovered gated platform; `1` any of those; `2`
usage or an invalid manifest. `--fail-on-gaps` promotes every optional level to required, so a
release-candidate run cannot go green while the device is unattached.

A skip is only allowed to stay green when the level is genuinely optional in the running profile.
The verdict is then `pass-with-gaps`, never `pass`.

## What the report contains

- source revision, branch, dirty-path count and sample;
- the engine identity computed exactly as `app/cmake/analysis_engine_id.cmake` does, plus the
  identity embedded in any existing build tree, so a stale build tree is visible;
- every toolchain name, version and path used by the profile, including the ones that were missing;
- the tier list, the budget, the budget actually used and the overbooking state;
- the full platform table with status and covering level;
- one row per level with tier, requiredness, status, duration, applied timeout, covered class count
  and log link;
- sanitizer environment and fuzz artefact paths, with copies taken into the report;
- attached device evidence, marked historical when no device level passed in the same run;
- performance medians per fixture and mode against the supplied baseline, flagging changes beyond
  20 percent as `regression` or `improvement`;
- an **uncovered platforms** table and an **uncovered scenario classes** table: everything with no
  passing evidence, each with a reason, plus every class the entry point declares it never exercises;
- the retention state of the report and the `prune` command that owns it.

Corpus size never appears as coverage. The class table is the coverage claim.

## Levels and profiles

`quality/levels.json` holds the wiring: id, tier, summary, required flag, timeout, tools, commands,
environment, covered classes, claimed platforms and artefact globs. Editing it is a reviewable
change; the tool validates it and fails on unknown levels, undeclared tiers, undeclared classes,
unmatched platforms and malformed commands.

## Path hygiene

Logs are committed next to the report, so absolute host prefixes are rewritten before the report is
written: the repository root becomes `<repo>`, the home directory `<home>`, the system temporary
directory `<tmp>`. Each level records how many occurrences it replaced and the report totals them.
Absolute tool paths stay in the toolchain table because they identify the run; a private path that
appears nowhere else is not scrubbed. Artefact globs such as `build/ci-logs/*.log` are expanded from
the repository root. Text artefact copies (`.log`, `.xml`, `.txt`, `.json`, `.md`) get the same
rewrite; other artefacts, such as fuzz inputs, are copied byte for byte.

## Build integrity

Every `cmake --build` in `app/hosttest/run.sh` runs under `tools/mint_build_guard.py`. The guard
records sources, headers and CMake files before and after the build. It fails the build with exit 3
when a compiler-depfile dependency or a CMake file changed while the build ran, or when a source file
appeared or disappeared. Restoring identical bytes, as a `git stash push` followed by `pop` does,
still counts as a change. Make had already linked objects from two revisions, which caused the
historical `CORE-01` `fieldBase` crash
([QA-10 evidence](../../quality/roadmap/evidence/QA-10-phase-b-regressions.md)). The guard never
retries: rebuild once the tree is quiet. Direct `cmake --build` and Gradle native builds outside
`run.sh` are not guarded.

## Retention

`quality/runs/` is committed evidence and grows. `prune` retires reports older than 30 days while
always keeping the newest 5 and every pinned report (`run --pin`, also the `pinned` marker file).
`--dry-run` prints the plan. CI artifact retention mirrors the policy: 14 days for `pr`, 30 for
`nightly`, 90 for `release`. See [`quality/runs/README.md`](../../quality/runs/README.md).

## Stateful runs

`state-edit-undo-redo` and `cache-corruption-recovery` are covered by two kinds of test,
and the difference matters to a reviewer:

- one transaction class each — cache equivalence breadth, ENOSPC, migration, archive,
  invalidation — under their own suites;
- one seeded mixed schedule (`program_state`, CTest `program_state`, part of `run.sh ci`)
  that ties those classes together. It edits, patches code and tables, changes prototypes
  and types, undoes and redoes, reopens, corrupts and truncates the derived cache,
  migrates a `MINTPR01` project, round-trips an archive, exports, and injects one storage
  failure and one overlapping patch that must be refused — then compares the result
  against an independent cacheless full analysis every fifth step.

`MINT_STATE_SEED` picks the schedule and defaults to `0x51a7e5eeda11`, so CI is
deterministic; `MINT_STATE_STEPS` is `12..400` (default `120`). The `pr` profile exports
`MINT_STATE_STEPS=12`, which still contains every mandatory step. A failure names the
seed, the step and the compared class, and reproduces by rerunning them; the contract is
in [`state-transactions.md`](state-transactions.md#12-the-seeded-stateful-schedule).
The per-class breadth and its substitution negatives stay with `program_cache` — this
suite adds sequence and mixing, not a second copy of that breadth.

## Declaring an honest blind spot

When a class is real but out of reach for this entry point, add it to `never_covered` with a reason.
An empty table is a claim; a table that names soak runs, upgrade-from-release, minified builds and
the x86-64 Android runtime is the truth. Do not move a class into a level that does not exercise it.

## Limits

- Levels are coarse: the host acceptance level reports one status for `run.sh ci`, with the CTest
  JUnit file as an artefact rather than one row per test.
- No CI runner has a device. `device` is optional, gapped on CI and listed under uncovered platforms
  until a runner with an emulator is wired.
- The Windows host is declared with `gate: never`, so it is visible in every report and gates
  nothing until a Windows runner exists.
- The nightly tier is still a bounded run (300 fuzz iterations). Campaign hours and coverage
  plateau analysis remain separate acceptance items. The stateful Program schedule is a CTest
  and runs in the `pr` tier at its short length; the long default is a manual or nightly call.
- Platform gating is per host OS and architecture. A macOS x86_64 machine matches no declared
  platform and so gates none of them; add one before qualifying on it.
- The report is not a release artifact of its own: `REL-02` owns the release manifest that
  references it.
