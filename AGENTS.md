# Mint agent instructions

## Delegated task naming

- Give agents and delegated tasks short, neutral names that describe the Mint engineering subsystem and validation outcome.
- Prefer names such as `parser_robustness`, `state_regression`, `corpus_validation`, `sanitizer_campaign`, and `loader_compatibility`.
- Do not use sensational or ambiguous security wording in task names. In particular, avoid names centered on exploitation, payloads, attacks, weaponization, or bypasses when the work is ordinary defensive testing.
- Keep task descriptions precise: identify the repository-owned component, local test inputs, sanitizer or oracle being used, expected evidence, and allowed fixes.
- Do not disguise prohibited work or evade safety controls. If a task is genuinely security-sensitive, describe it accurately and keep it within authorized defensive testing of Mint.
- Treat sanitizer findings as unconfirmed robustness defects until reproduced and classified. Do not call them vulnerabilities without evidence.

## Validation scope

- Run robustness campaigns only against Mint's local parsers, loaders, persistence code, and repository-owned fixtures or explicitly documented corpus inputs.
- Preserve failing inputs privately as regression artifacts; reports should contain the minimal technical evidence needed to reproduce the Mint defect.
- Never execute analyzed binaries or use Pixel/device data unless the user explicitly places them in scope.

## Roadmap execution

- The [roadmap](now-to-production-roadmap.md) is the scope source. Execution is tracked by `tools/mint_roadmap.py` in `quality/roadmap/state.json`; follow [the orchestration protocol](docs/production/roadmap-orchestration.md).
- Take work only from `python3 tools/mint_roadmap.py next`. Do not start a task that the ledger does not offer or that still has an open blocker.
- Close with `close ID --note ... --evidence ... --sync`. Unfinished work becomes `block` with a reason, never a speculative `close`. Do not use `--force` to hide a red ledger.
- One roadmap ID per delegated task. Unrelated defects found on the way get their own blocked note or ledger entry.
- Evidence paths must be repository-relative and real. A sanitizer finding is unconfirmed until reproduced and classified.
- `python3 tools/mint_roadmap.py verify` and `python3 -m unittest tools.tests.test_mint_roadmap` must pass before reporting a ledger change.
- OpenCode wiring lives in `.opencode/agents`, `.opencode/commands` and `.opencode/skills`. Start from `/roadmap/next` or `/roadmap/run`; keep closure on the orchestrator. After editing that directory run `python3 tools/mint_check_opencode.py` and its unit test.
