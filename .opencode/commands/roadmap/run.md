---
description: Run the roadmap loop — preflight, dispatch, review, close
agent: roadmap-orchestrator
---

Run the full orchestration loop from the `roadmap-orchestration` skill.

Preflight:

!`python3 tools/mint_roadmap.py verify; python3 tools/mint_roadmap.py sync --check; python3 tools/mint_roadmap.py status; python3 tools/mint_roadmap.py gate`

Candidate prompts:

!`python3 tools/mint_roadmap.py plan --width 3 --single-wave --prompts`

$ARGUMENTS names task IDs to run, or a wave width such as `2`. Without arguments take the top
dispatchable P0 and run a width of one. Dispatch with the `subagent` tool (`roadmap-worker`), review
each report against the review checklist, close with real evidence, and finish with `verify` plus a
wave summary. Stop and report instead of dispatching when preflight is red or `next` is empty.
