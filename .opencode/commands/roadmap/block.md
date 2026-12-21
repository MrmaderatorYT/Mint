---
description: Record a blocker on a roadmap task
agent: roadmap-orchestrator
---

!`python3 tools/mint_roadmap.py status; python3 tools/mint_roadmap.py next --limit 5`

Block task **$1** for reason `$2`.

```sh
python3 tools/mint_roadmap.py block $1 --note "$2" --blocked-by <TASK-ID>
```

Only add `--blocked-by` when a real open task is the cause; otherwise the reason must name the missing
input, decision or environment. Keep the task's owner intact and say what would unblock it. If the
blocker is another open task, check whether it is already in the eligible set and report that instead
of waiting.
