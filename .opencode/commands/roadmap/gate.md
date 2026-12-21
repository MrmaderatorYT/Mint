---
description: Show phase and hard gates, and how to move them
agent: roadmap-orchestrator
---

!`python3 tools/mint_roadmap.py gate --strict; python3 tools/mint_roadmap.py status`

Explain each open phase gate and hard-gate item that matters now: the roadmap exit artifact, the
evidence already on disk, and the smallest missing proof. `$ARGUMENTS` names a gate or phase to focus.

To move a gate only after the artifact exists:

```sh
python3 tools/mint_roadmap.py set-gate --phase B --status pass \
  --evidence quality/releases/<candidate>/report.md --note "<what it proves>"
python3 tools/mint_roadmap.py set-gate --gate HARD-03 --status pass --evidence <report> --note "..."
```

Never mark a gate green from a partial wave; `HARD-02` stays open while a P0 or P1 is open.
