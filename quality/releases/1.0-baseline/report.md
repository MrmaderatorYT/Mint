# Phase A exit artifact — baseline and contract

Gate A asks for four things: a scope signed in the repository, a P0/P1 list, a measured baseline, and
no invented readiness percentages. This file is the fourth of those and points at the others.

## 1. Signed scope

| Source | What it fixes |
| --- | --- |
| `now-to-production-roadmap.md` | Task text, priorities, phases, per-section acceptance, the 1.0 hard gate (§16) |
| `AGENTS.md` | Validation scope: local parsers, loaders, persistence, repository fixtures only; no device or Pixel data unless put in scope; no execution of analyzed binaries |
| `docs/production/roadmap-orchestration.md` | Execution protocol, gate and closure rules |
| `docs/production/acceptance-journeys.md` | The journeys the contract is accepted against |

The scope was adopted unchanged; no task text was edited during phase A. Checkbox state is generated
from `quality/roadmap/state.json`, never typed.

## 2. P0/P1 register

`docs/production/known-issues.md` carries the BLK register with owners and reproduction notes. The same
items are the open ledger tasks. The register distinguishes confirmed from unconfirmed findings;
sanitizer reports stay unconfirmed until reproduced and classified — `quality/qualification/SANITIZER.md`
records one classified as harness, not product.

## 3. Measured baseline

Every number below comes from a command run against this revision, not from an estimate. The tree was
dirty throughout (`git status` carries other waves' work), so this is a development baseline.

### Contract and matrix

| Check | Result |
| --- | --- |
| `tools/mint_roadmap.py verify` | `118 tasks, 10 hard gates, ok` |
| `tools/mint_verify_support_matrix.py` | `48 target tuples, 528 operation cells`, exit 0 |
| Matrix unit tests | 4 tests OK |
| Core 1.0 corpus qualification | 16 ELF64 samples, 4 toolchain triples, 2 raw mappings, 7 explicit rejections, exit 0 |
| Secondary profile qualification | 13 families, 19 samples, 11 profiles promoted on 6 operations each |

### Host suites actually run in phase A

| Suite | Result |
| --- | --- |
| State transactions (`prod003`) | 11/11 |
| Quality tool | 38 own tests + 56 combined OK |
| Loader contracts incl. two real NDK libraries | 2230 synthetic, 2232 per real library, 0 failures, 0 warning on ordinary linker output |
| Exception metadata | 1293 checks |
| Atomic/exclusive lift | 13497 checks |
| Memory summary lattice | 3414 + 387 checks |
| Function origin contracts | 62 checks |
| Debug object identity | 99 checks |
| Open contract (no execute/plugin/socket) | 96 checks |
| Fuzz wiring / smoke / regressions | 7/7, 3/3 (531 s), 0 crashes in 8 min 51 s |
| JVM | `compileDebugJavaWithJavac`, module unit suite, 6 support-matrix tests |

### Corpus

`quality/corpus/manifest.json` under a checked contract: 23 validator tests, every entry carries origin,
licence, checksum, format/ISA/ABI, compiler and flags, debug/stripped, expected properties, limits and
reason; the public/closed split is enforced.

## 4. What is not known (no percentages)

- Device journeys: no attached device in this run. Every Android-side claim stays "documented or
  compilation-only", never "verified".
- The 24 CPU-hour fuzz campaign per parser surface is not done; only a 531 s smoke pass exists.
- The `pr` profile is red on this tree because `host-acceptance` compiles against other waves'
  in-flight edits. The red is attributable, not hidden.
- Release candidate evidence (HARD-03…HARD-10) is untouched.
- Phase B work is dispatched but not closed; this artifact claims none of it.

Readiness is stated as counts of closed tasks and named gaps, never as a percentage.
