# Ledger CLI cheat sheet

Repository root: `Mint`. All commands are safe to run from a worker unless marked otherwise.

```sh
# read-only
python3 tools/mint_roadmap.py status
python3 tools/mint_roadmap.py next --limit 5
python3 tools/mint_roadmap.py gate
python3 tools/mint_roadmap.py verify
python3 tools/mint_roadmap.py sync --check
python3 tools/mint_roadmap.py plan --width 2 --single-wave --prompts

# worker
python3 tools/mint_roadmap.py start STATE-02 --owner roadmap_b_state_02
python3 tools/mint_roadmap.py block STATE-02 --note "needs ABI-05" --blocked-by ABI-05
python3 tools/mint_roadmap.py unblock STATE-02 --clear-blockers

# orchestrator only
python3 tools/mint_roadmap.py close STATE-02 --note "..." --evidence <path> --sync
python3 tools/mint_roadmap.py reopen STATE-02 --note "<gap>" --sync
python3 tools/mint_roadmap.py waive QA-09 --note "..." --approved-by lead \
  --gate-impact "baseline only" --hard-gate-impact "HARD-03" --sync
python3 tools/mint_roadmap.py set-gate --phase B --status pass --evidence <report> --note "..."
python3 tools/mint_roadmap.py sync --write
python3 tools/mint_roadmap.py verify --adopt-roadmap
```

Exit codes: `0` ok, `1` invalid ledger/drift/failed check, `2` usage or validation error.
`--force` only for adoption or restoring a mistyped closure.

Agent unit tests:

```sh
python3 -m unittest tools.tests.test_mint_roadmap
```
