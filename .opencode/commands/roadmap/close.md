---
description: Close one roadmap task after reviewing its evidence
agent: roadmap-orchestrator
---

Close task **$1** with evidence `$2`.

!`python3 tools/mint_roadmap.py status; python3 tools/mint_roadmap.py gate`

Before closing, for every path in `$2`:

1. confirm it exists and read it;
2. run the narrow test it names when that is cheap;
3. confirm the diff stays inside the task and the tests are semantic.

Then:

```sh
python3 tools/mint_roadmap.py close $1 --note "<what changed and how it was verified>" \
  --evidence <path> --evidence <path> --sync
```

If evidence is thin, run `reopen $1 --note "<gap>"` instead and say what is missing. Finish with
`python3 tools/mint_roadmap.py verify`.
