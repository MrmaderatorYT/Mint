# QA-09 — Versioned baselines

Outcome: coverage, cost and reviewed pseudo-C are stored in `quality/baselines` and compared by
`tools/mint_baseline.py`. How to read and change them: `docs/production/baselines.md`.

- 13 binaries of seven instruction sets, 6 cost rows, 24 reviewed bodies. The check takes 80 seconds and runs as
  the test `quality_baseline`.
- Two runs in a row have no difference. A changed stored value is reported as `worse` or `changed` with exit
  code 1; `tools/tests/test_mint_baseline.py` covers the direction, the tolerance, a missing input and an update
  without a reason or a reviewer.
- An update is refused when the recovered C of the semantic fixture gives another result than its source.

Found while making the first baseline: on AArch64, 98 of 200 sampled Lua functions were reported as
`budget-exhausted`, so batch use treated them as unusable. Only hints about callee layouts were missing. They are
`partial` now and no sampled function is without C.

Limits: cost is stored for one host system. Review means that the text was read and the code was run beside its
source by the author.

## Correction after closing

Peak memory depended on what else the machine did. While a compiler ran beside it, the same program needed up to twice
as much and the check failed without a change. The allocator of macOS keeps memory for each processor and gives it back
late. The tool now fixes three of its settings; equal runs differ by up to 13%, busy or not.
