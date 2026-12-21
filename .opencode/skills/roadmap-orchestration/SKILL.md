---
name: Roadmap orchestration
description: Dispatch, review and close Mint roadmap tasks through the ledger with one worker per task, honest evidence and phase gates
---

# Roadmap orchestration

Execution protocol for the `roadmap-orchestrator` and `roadmap-worker` agents. Scope rules live in
`AGENTS.md`, task definitions in `now-to-production-roadmap.md`, and the human-facing description in
`docs/production/roadmap-orchestration.md`. The ledger is `quality/roadmap/state.json`, driven only
through `tools/mint_roadmap.py`.

## Ground truth

| Artifact | Role |
| --- | --- |
| `now-to-production-roadmap.md` | Task text, priority, phases, acceptance blocks, hard gates |
| `quality/roadmap/state.json` | Owner, status, blockers, evidence, waivers |
| `tools/mint_roadmap.py` | Readiness, validation, checkbox sync |
| `docs/production/support-matrix.json` | Per-cell limits and status for format/ISA/ABI/operation |
| `docs/production/known-issues.md` | Open BLK entries that may overlap the task |

The ledger never proves correctness. It records who took a task and which evidence exists.

## Orchestrator loop

### 0. Preconditions

```sh
python3 tools/mint_roadmap.py verify
python3 tools/mint_roadmap.py sync --check
```

Stop on any problem: a red ledger means the last closure or the roadmap is inconsistent, and
dispatching on top of it spreads the error.

### 1. Orientation

```sh
python3 tools/mint_roadmap.py status
python3 tools/mint_roadmap.py gate
python3 tools/mint_roadmap.py next --limit 3
```

Report phase, open P0 count, gate state and the selected IDs. Wave width: 1 task for `P0`, at most 3
tasks when their files clearly do not overlap. If `next` is empty, report why (gate unpassed, all
blocked) and stop.

### 2. Build prompts

```sh
python3 tools/mint_roadmap.py plan --width <N> --single-wave --prompts --output quality/roadmap/plan/next.md
```

The generated prompt already carries the task, section acceptance and the Definition of Done. Pass it
to the child unchanged and add:

- repository root and the scope rules from `AGENTS.md`;
- owner name `roadmap_<phase>_<id>`;
- the instruction to load this skill, section "Worker loop";
- the report format and the rule that evidence paths must exist;
- overlap information when several tasks run in the wave.

### 3. Dispatch

Call the `subagent` tool once per task, `agent: roadmap-worker`. Children always run in the
background; do not poll. Continue reviewing finished children or briefing the next one while others
work. Do not dispatch a task that `next` did not return, even when it looks urgent.

### 4. Review

For each report, check in this order:

1. **Evidence exists.** `read` every reported path; a missing file fails the closure.
2. **Tests are real.** Semantic assertions, boundaries and a negative case; a snapshot of pseudo-C or
   a count is not proof. Confirm the commands in the report match tests in the diff.
3. **Scope.** Changed files belong to the task. Unrelated refactors were split off.
4. **Analyzer invariants.** If the task touched analysis, confirm the paired freshness/undo/reopen or
   cache test exists where the roadmap asks for it.
5. **Honesty.** Limits stated, unsupported paths left explicit, no invented semantics.

Then either close or send the work back.

### 5. Close

```sh
python3 tools/mint_roadmap.py close <ID> --note "<change and how it was verified>" \
  --evidence <test> --evidence <report> --sync
```

Notes name the change and the verification, not the worker's mood. One evidence entry may be the test
file; a second should be the suite that ran. P0 wants both plus, where relevant, the report under
`quality/`.

### 6. Return the work

- Evidence thin: `reopen <ID> --note "<gap>"` and re-dispatch with the gap spelled out.
- Externally stuck: `block <ID> --note "<missing input>" --blocked-by <TASK-ID>`.
- Behavior wrong but the task is unfinished: keep it `in_progress` and dispatch a correction.

### 7. Wave summary

```sh
python3 tools/mint_roadmap.py verify
```

Report closed IDs, verdicts, remaining limits, and the next candidate. Board state now differs from a
moment ago, so never claim suite-wide green from a previous run.

## Gates

A phase `pass` needs its exit artifact from roadmap section 14:

```sh
python3 tools/mint_roadmap.py set-gate --phase B --status pass \
  --evidence quality/releases/<candidate>/report.md --note "<what it proves>"
```

Hard gates need release-candidate evidence: full suites, device journeys, fuzz campaigns, soak. Never
mark `HARD-02` while a P0/P1 is open in the accepted contract. A P0 waiver requires
`--hard-gate-impact` and stays visible until `HARD-02` is settled:

```sh
python3 tools/mint_roadmap.py waive <ID> --note "<why>" --approved-by <name> \
  --gate-impact "<effect on the phase>" --hard-gate-impact "HARD-02 until <condition>" --sync
```

## Worker loop

1. `start <ID> --owner <owner>`.
2. Read task text, acceptance, support matrix cells, known issues, implementation, existing tests.
3. Implement minimally; add positive and negative tests in the nearest existing suite.
4. Run the narrow target, then the subsystem suite. Reproduce sanitizer reports before classifying.
5. `block` with a reason when an input, decision or scope call is missing.
6. Report changed files, commands with results, evidence paths, limits.

Workers do not run `close`, `sync` or `init`. A worker that closes its own task removes the review
gate.

## Failures and abstention

| Situation | Action |
| --- | --- |
| `verify` fails | Fix the ledger first, no dispatch |
| Worker dies or goes idle mid-task | Inspect the tree, then reopen/continue or block with the state found |
| Evidence path missing | Reopen; do not close "on the promise" |
| Test passes only with a changed expectation | Reopen; confirm the expectation is justified |
| Task exceeds one worker session | Split the remainder into a new blocked note on the same task, keep the first part closed only if it stands alone |
| User asks for a single task | Run the loop for that ID only, still with review and evidence |

## Anti-patterns

- Closing several tasks on one vague note.
- Using `--force` to unblock a closure.
- Dispatching the whole backlog at once.
- Letting a worker edit the roadmap checkbox directly.
- Marking a gate green because "most" tasks are done.
- Reporting `P0` fixed because the build compiles.
