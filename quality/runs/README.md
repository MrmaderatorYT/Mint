# `quality/runs` retention

This directory holds one subdirectory per `tools/mint_quality.py run`, each with `report.md`,
`report.json`, its logs and any copied artefacts. A report is evidence for one source revision and
engine identity; nothing rewrites it, only `prune` removes it.

## Policy

- Default age: **30 days**. `prune` removes report directories older than that.
- Default keep: the newest **5** reports survive regardless of age.
- Pinned reports never go: `run --pin` (release and release-candidate runs) writes a `pinned` marker
  and sets `pinned: true` in `report.json`.
- `quality/runs/README.md` itself is not a report and is ignored by `prune`.
- A prune pass prints what it keeps and why, so the outcome is reviewable.

```sh
python3 tools/mint_quality.py prune --dry-run              # plan against the defaults
python3 tools/mint_quality.py prune --older-than 30 --keep 5
```

CI artifact retention follows the same shape and stays shorter than the local policy: 14 days for
the `pr` tier, 30 for `nightly`, 90 for `release`. A release report that must outlive the artifact
window belongs in `quality/releases/<candidate>/`, not in an aged-out run directory.

## What is committed

- `report.md` and `report.json` — the result.
- `logs/*.log` — command output, with absolute host prefixes rewritten to `<repo>`, `<home>` and
  `<tmp>` so a checked-out copy stays readable on another machine.
- `artefacts/` — copies of fuzz and CTest outputs, up to 8 MiB per file.

Absolute tool paths remain in the report's toolchain table because they identify the run. Nothing
here is a binary input: corpus members belong under `quality/corpus/`.
