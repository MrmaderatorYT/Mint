# Mint user documentation

Entry point for the `docs/user/` tree. Engineering references live under
`docs/production/` and are linked, not duplicated; the roadmap is the scope
source.

Mint is an Android binary-analysis workspace for native binaries, currently a
`0.11 Preview`. This tree describes what the shipped build does today, including
the parts that are partial, experimental or absent.

## Status markers

Each page carries one marker at the top:

| Marker | Meaning |
| --- | --- |
| `verified here` | The commands and outputs on the page were executed in this tree on the stated revision with the host engine. |
| `documented, unverified here` | Written from source, tests and build configuration without executing the flow — usually because it needs an attached device. |
| `mixed` | Both, stated per section. |
| `restated` / `reconstructed` | Derived from another repository document; the origin is named on the page. |

A marker is about the evidence behind the page, not about the feature status. For
status, only the [support matrix](../production/support-matrix.json) counts.

## Pages

| Page | What it answers | Marker |
| --- | --- | --- |
| [Installation and prerequisites](installation.md) | What to install, where data lives, how to upgrade | `documented, unverified here` |
| [Quick start](quick-start.md) | One supported file from import to a first patch, Android and host | `mixed` |
| [Статичний аналіз у Mint](learn-uk.md) | Як пройти 25 уроків, знайти потрібну вкладку та перевірити висновок | `verified here` |
| [Settings and battery rules](settings.md) | Fonts, themes, workspace power profiles and automatic overrides | `mixed` |
| [Tutorials](tutorials.md) | Four guided exercises: read, edit, back up, automate | `mixed` |
| [Projects and their files](projects.md) | The start screen, what a project file in `Documents/Mint` holds, when it is written, how to give a project to somebody | `mixed` |
| [Coming from Ghidra](from-ghidra.md) | The Ghidra-style windows: names, keys, what differs and what is missing | `mixed` |
| [What each window shows](windows.md), [Що показує кожне вікно](windows-uk.md) | Every window in simple words: what it is, what it is for, how to read it; also IR, Memory Writes and Memory Map | `mixed` |
| [How to read the support matrix](support-matrix.md) | Which cells are production, exactly, and why partial is not complete | `documented from the matrix` |
| [Unknown and fallback behaviour](unknown-and-fallback.md) | What partial, unsupported, budget-exhausted, cancelled and error look like | `verified here` |
| [Backup and recovery](backup-and-recovery.md) | What a backup holds, what restore refuses, how recovery degrades | `documented, unverified here` |
| [Patch limitations](patch-limitations.md) | File-backed-only patching, zero-fill, assembler bounds, export, patched-bytes vs. metadata boundary | `mixed` |
| [Headless and SDK contracts](headless-and-sdk.md) | CLI grammar, exit codes, DSL, batch, merge, Lua, plugins | `mixed` |
| [Known issues](known-issues.md) | Open findings, workarounds, gaps that are not defects | `restated` |
| [Changelog](changelog.md) | Version history reconstructed from tags and release records | `reconstructed` |

## Check the links

`check_links.py` in this directory resolves every relative path and heading
anchor in the tree. It exits 0 when clean and 1 on any break.

```bash
python3 docs/user/check_links.py
python3 -m unittest docs.user.tests.test_check_links
```

The checker's own tests cover a resolving path, a dangling path, a dangling
anchor, external-scheme skipping and the exit status.

## Related engineering documents

These are owned outside `docs/user/`; read them when a user page points at a
contract:

| Document | Contents |
| --- | --- |
| [support-matrix.json](../production/support-matrix.json) | Authoritative per-cell status, limits and mapped suites |
| [acceptance-journeys.md](../production/acceptance-journeys.md) | How each shipped surface is exercised |
| [known-issues.md](../production/known-issues.md) | Engineering register behind the user-facing known issues |
| [migration-policy.md](../production/migration-policy.md) | Supported Program versions and upgrade rules |
| [security-model.md](../production/security-model.md) | Trust boundaries for input, archives, debugger and plugins |
| [state-transactions.md](../production/state-transactions.md) | Save/undo/atomicity guarantees |
| [quality-entry-point.md](../production/quality-entry-point.md) | How to produce a test report |
| [roadmap-orchestration.md](../production/roadmap-orchestration.md) | Ledger and phase-gate protocol |
| [now-to-production-roadmap.md](../../now-to-production-roadmap.md) | Tasks, acceptance and 1.0 gates |
| [README.md](../../README.md) | Build, test and capability overview |

## What this tree does not promise

- No page marks a production cell as complete beyond its matrix limits.
- Doctor-level device steps are unverified until someone runs them on a device;
  the markers say so per page.
- Absent features are stated as absent — the interpreter has no workspace or
  headless command, DEX/APK has no patch or ABI path, Mach-O has no dSYM binding,
  and RISC-V E/Q and the Windows ARM64 ABI are unsupported.
