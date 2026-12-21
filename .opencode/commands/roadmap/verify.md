---
description: Verify ledger/roadmap consistency and run the orchestrator unit tests
agent: roadmap-orchestrator
---

!`python3 tools/mint_roadmap.py verify; python3 tools/mint_roadmap.py sync --check; python3 -m unittest tools.tests.test_mint_roadmap`

Report each problem, whether the drift is a ledger bug or a stale roadmap box, and the smallest fix.
Set `--adopt-roadmap` only when the roadmap intentionally changed. $ARGUMENTS adds checks when given.
