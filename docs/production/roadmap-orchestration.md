# Roadmap orchestration

The [production roadmap](../../now-to-production-roadmap.md) defines what blocks 1.0 and in which
order. It deliberately does not track who took a task, what evidence closed it, or which phase may
start. [`tools/mint_roadmap.py`](../../tools/mint_roadmap.py) adds that execution layer on top of
the same document. The roadmap stays the source of task definitions and release gates; the ledger in
`quality/roadmap/state.json` records execution.

This is a dispatch and audit aid, not proof of completion. A green ledger is worth exactly the
evidence recorded in it.

## Model

- **Tasks** are parsed from the roadmap task lines (`- [ ] **ID / Pn:** ...`). IDs, priorities and
  sections come from the document. A task ID is unique and must use a mapped prefix.
- **Phases** follow roadmap section 14: `A` baseline and contract, `B` integrity and correctness,
  `C` core analysis quality, `D` product and scale, `E` hardening, `F` release candidate, `G` 1.0
  and support. A task belongs to the phase where it must land. Corpus, CI, security and
  documentation tasks marked `early-start` are dispatchable before their landing phase, matching the
  roadmap rule that they run in parallel.
- **Hard gates** are the ten checklist items of roadmap section 16.
- **Statuses** are `pending`, `in_progress`, `blocked`, `done` and `waived`.
  `waived` never means "probably fine": it needs a reason, an approver, the gate impact and, for a
  P0, the hard-gate impact.
- **Evidence** is a repository-relative test, report or fixture. P0/P1 closure needs at least one
  existing evidence path, except items adopted from an already checked roadmap box; a completion
  note is always required.
- Phase `pass` requires gate evidence. A phase marked `pass` while tasks are still open is reported
  by `verify` and `gate --strict`, so the claim cannot quietly stand.

Readiness is derived only from the ledger, the phase order and explicit blockers. Nothing is
inferred from prose or from an uncommitted local branch.

## Commands

Run from the repository root. Mutating commands and `verify` take an exclusive lock on
`quality/roadmap/.lock`; the ledger is published with a temporary-file write, `fsync` and atomic
rename.

```bash
python3 tools/mint_roadmap.py init                 # one-time: create the ledger
python3 tools/mint_roadmap.py status               # coverage, open P0, problems
python3 tools/mint_roadmap.py next --limit 5       # dispatchable tasks only
python3 tools/mint_roadmap.py plan --prompts --output quality/roadmap/plan/next.md
python3 tools/mint_roadmap.py start STATE-02 --owner roadmap_b_state_02
python3 tools/mint_roadmap.py close STATE-02 --note "..." --evidence path/to/test --sync
python3 tools/mint_roadmap.py block CORE-01 --note "waits on ABI storage" --blocked-by ABI-05
python3 tools/mint_roadmap.py waive QA-09 --note "..." --approved-by lead \
  --gate-impact "baseline only" --hard-gate-impact "HARD-03" --sync
python3 tools/mint_roadmap.py gate                 # phase and hard-gate state
python3 tools/mint_roadmap.py set-gate --phase B --status pass \
  --evidence quality/releases/<candidate>/report.md --note "phase B closed"
python3 tools/mint_roadmap.py verify               # ledger <-> roadmap consistency
python3 tools/mint_roadmap.py sync --check         # exit 1 on checkbox drift
```

Exit codes: `0` success, `1` invalid ledger, drift or a failed `verify`/`status`/`--strict` gate,
`2` usage or validation error. `next`, `gate` and `plan` report problems as warnings so they stay
usable during a normal working day; `verify` and `sync --check` are the enforcing commands.

`verify` fails on a dependency cycle, a closed task without evidence, a closed task whose roadmap
box is unchecked, a waiver without all fields, a passed gate with open tasks, and evidence paths
that disappeared. `sync --write` is the only command that edits the roadmap checkboxes; it keeps the
document digest in the ledger.

## Agent protocol

The provided text below is a starting point, not a substitute for reading the requirement.

1. **Lead** runs `verify` on a clean ledger, then `status`, `gate` and `plan`. It never schedules a
   task that `next` does not offer.
2. One task maps to one delegated agent. Names stay neutral and subsystem-scoped, as required by
   [AGENTS.md](../../AGENTS.md): `roadmap_b_state_02`, `roadmap_c_cfg_03`,
   `roadmap_e_qa_06`. A task that turns out to contain two independently testable defects is split
   into a new blocked note plus a follow-up ledger entry, not silently widened.
3. The agent receives the generated prompt, which contains the task text, the section's acceptance
   criteria and the Definition of Done from roadmap section 15.
4. The agent runs the tests it added and records them with `close --evidence`. A sanitizer finding
   stays unconfirmed until reproduced and classified. Work that cannot finish becomes `block`, with
   the reason and the blocker, never a `close`.
5. The lead re-runs `verify`, reviews the diff of the ledger and reopens work that the evidence does
   not support.
6. Phase gates move only with `set-gate --phase X --status pass --evidence ...` after the phase's
   exit artifact exists (roadmap section 14, "Вихідний артефакт / gate").
7. Hard gates `HARD-01`–`HARD-10` move with `set-gate --gate HARD-0N --status pass --evidence ...`.
   Only the release candidate itself may close them.

Never use `--force` to make a red ledger green. Use it to adopt a newer roadmap revision or to
restore an accidentally closed task.

## What closure needs

Roadmap section 15 and its Definition of Done still govern: code, integration, validity after edits
and reopen, adequate tests, evidence and documentation. The ledger enforces the mechanical minimum:

- a note naming the change and how it was verified;
- at least one existing evidence path for P0/P1;
- no open blocker;
- a synced roadmap checkbox.

A helper, a demo, a mock-only test or a successful compilation does not close a task, and the ledger
cannot detect that for you.

## OpenCode wiring

The repository ships the orchestration as OpenCode project configuration, so the loop can run from a
session instead of the shell. New sessions in this repository start as `roadmap-orchestrator`, a
primary agent that cannot edit code outside `quality/roadmap/**`, may run only ledger and read-only
Git commands without asking, and may dispatch exactly one subagent: `roadmap-worker`.

| Piece | File | Behavior |
| --- | --- | --- |
| Orchestrator | `.opencode/agents/roadmap-orchestrator.md` | Preflight, wave selection, review, closure and gate moves |
| Worker | `.opencode/agents/roadmap-worker.md` | One task, tests and evidence; `close`/`sync` denied |
| Skill | `.opencode/skills/roadmap-orchestration/` | Full dispatch/review protocol and CLI cheat sheet |
| Commands | `.opencode/commands/roadmap/` | `/roadmap/next`, `/roadmap/run`, `/roadmap/close`, `/roadmap/block`, `/roadmap/status`, `/roadmap/verify`, `/roadmap/gate` |
| Config | `.opencode/opencode.jsonc` | Default agent and permission baseline |

Closure staying with the lead is deliberate: a worker that could close its own task removes the
review gate. Workers still run `start` and `block` themselves.

Typical use:

```text
/roadmap/next              # phase, gates, candidates and prompts
/roadmap/run 1             # run one wave task end to end
/roadmap/close STATE-02 quality/.../test.cc quality/.../report.md
```

`/roadmap/run` keeps the full loop, including review; `/roadmap/next` only plans. The commands
inject live ledger output, so their shell blocks bypass the agent's shell prompt. Keep them free of
untrusted arguments.

Selecting another agent (for example Build) leaves the wiring available; `/roadmap/*` switches back
for that prompt. To stop new sessions starting as the orchestrator, drop `default_agent` from
`.opencode/opencode.jsonc`.

Validate the wiring after any edit to `.opencode`:

```bash
python3 tools/mint_check_opencode.py
python3 -m unittest tools.tests.test_mint_check_opencode
```

The checker verifies frontmatter, permission actions and effects, agent references, default-agent
viability, skill citations, and that shell snippets name existing repository scripts. It does not
replace a real session: a broken permission order can still be valid YAML.

## CI

`verify` and the tool's own unit tests belong in the pull-request job. The ledger is committed, so a
drift or a fabricated closure is reviewable. Candidate reports and private binaries stay out of the
repository; evidence paths point at committed reports or a controlled artifact store.

```bash
python3 -m unittest tools.tests.test_mint_roadmap
python3 tools/mint_roadmap.py verify
```

## Limits

- The ledger does not run analyses, builds or devices. It records that a run happened and where the
  output lives.
- Phase and task mapping is static. A roadmap restructuring needs
  `verify --adopt-roadmap` plus a review of the changed IDs.
- The roadmap remains authoritative for scope. A deleted task line is reported as an unknown ledger
  entry and is pruned by `verify --adopt-roadmap`; the ledger is not a second specification.
- Waivers are only as trustworthy as the approver. A P0 waiver keeps its hard-gate impact recorded
  until `HARD-02` is settled.
- Checkbox synchronization is line-oriented. Duplicate or reformatted task lines are caught by
  `verify`, not guessed.
- The lock covers one working copy. Two clones still need ordinary Git merging; the ledger is a JSON
  file and merges like any other.
