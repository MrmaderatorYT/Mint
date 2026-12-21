---
description: Show current roadmap phase, gates and the next dispatchable tasks
agent: roadmap-orchestrator
---

Ledger preflight (verify, drift, status, gate, next):

!`python3 tools/mint_roadmap.py verify; python3 tools/mint_roadmap.py sync --check; python3 tools/mint_roadmap.py status; python3 tools/mint_roadmap.py gate; python3 tools/mint_roadmap.py next --limit 5`

Generated prompts for the first candidates:

!`python3 tools/mint_roadmap.py plan --width 3 --single-wave --prompts`

Report the phase, open P0 count and gate state in one short block, then the dispatchable IDs.
$ARGUMENTS selects a narrower subset or wave width when given.
