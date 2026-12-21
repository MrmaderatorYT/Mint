# REL-06 · user documentation

Owner `roadmap_b_rel_06`. Revision `4dcfdf3` plus uncommitted working-tree changes.
Scope: a new `docs/user/` tree. `docs/production/**`, `tools/**` and `.github/**`
were read, never edited.

## Outcome

Ten pages plus an index, covering every required item: installation, quick start,
support matrix mapping, tutorials, unknown/fallback, backup/recovery, patch
limitations, SDK/headless contract, known issues, changelog. The support-matrix
page cites exact cell ids and limits and states the §2 "partial is not complete"
rule. Feature absence is stated as absence: no interpreter command, no DEX/APK
patch or ABI path, no Mach-O dSYM binding, `aapcs32-vfp` / RISC-V E/Q / Windows
ARM64 ABI unsupported.

## Pages

| File | Marker | Content |
| --- | --- | --- |
| `docs/user/index.md` | — | Link index, marker legend, related engineering docs, non-promises |
| `docs/user/installation.md` | documented, unverified | Prereqs, build flags, storage paths, upgrade/version rules |
| `docs/user/quick-start.md` | mixed | Android import flow + verified host transcript, first patch |
| `docs/user/tutorials.md` | mixed | Read/edit/back-up/automate exercises with expected failures |
| `docs/user/support-matrix.md` | documented from the matrix | Production cells and limits verbatim, experimental list, unsupported cells, exclusions |
| `docs/user/unknown-and-fallback.md` | verified | Real partial/error/unsupported transcripts and semantics |
| `docs/user/backup-and-recovery.md` | documented, unverified | Archive members, limits, restore rejections, degraded recovery |
| `docs/user/patch-limitations.md` | mixed | File-backed/overlap/zero-fill rules, assembler bounds, reanalysis policy |
| `docs/user/headless-and-sdk.md` | mixed | Grammar, exit codes 0/1/2/130, DSL, batch, merge, Lua, plugin trust |
| `docs/user/known-issues.md` | restated | User restatement of the register, one local check of BLK-05 |
| `docs/user/changelog.md` | reconstructed | Tag-derived history, no invented release dates |
| `docs/user/check_links.py` | — | Relative path + anchor checker, exit 0/1/2 |
| `docs/user/tests/test_check_links.py` | — | Positive, negative path/anchor, skip and CLI-status tests |

## Claims executed against the engine

All on `build/hosttest/mint_headless` with `app/src/main/assets/libmintdemo.so` or
the debug APK:

- `summary`, `functions`, `ir`, `cfg`, `decompile` output quoted verbatim;
  `5 incomplete`, `file-backed 448 / 1760` quoted from real output.
- `partial` header + `partial: Instruction semantics are unmodeled: fcsel (0x4874)`
  and the `op_undefined()`/`unmodelled instruction` emission at `0x4868`.
- `decompile 0xffffffffffffffff` → `error` text and exit 1 (BLK-01 behaviour).
- DEX `json` → `{"schema":1,"error":"DEX export is not supported yet"}` and exit 1.
- `--raw mips` → unknown architecture rejection; `interp` → `unknown command`.
- Patch at `0x8b00` → `bad-format: patch must be uniquely mapped and file-backed`.
- Edit without `--project` → `io-error: open a persistent project first`;
  `compare-apply` without `--allow-edits` → `comparison transfer requires --allow-edits`.
- `asm-preview` success (`22 00 00 8b`) and width error; patch + `export-patched`
  on a project changed exactly 2 bytes at file offset `0x760` and left the asset
  untouched; `userAnnotations` in `json` shows the persisted comment after reopen.
- Exit codes: 0 (edit/export/usage-with-args), 1 (failures), 2 (no args).
- The 0.8 artifact embeds `4dcfdf3…`, equal to the `0.8-preview` commit (BLK-05).
- Test names `headless_summary`, `headless_script`, `headless_batch` read from
  `app/hosttest/CMakeLists.txt`.

## Documented but unverified

- Every Android-only step: Welcome/import, long-press editors, patch comparison
  UI, storage-picker backup/restore, plugin loader, debugger UI. No device was
  attached.
- Archive byte layout and restore rejections: read from
  `app/src/main/java/com/ccs/mint/ui/ProjectArchive.java`, not exercised.
- Lua/plugin ABI statements: read from `README.md` and the SDK headers; no plugin
  or Lua script was run.
- Batch exit codes/status table and merge contract: read from `README.md`,
  `tools/mint_batch.py`, `tools/mint_merge.py`; only a `--command functions` run
  check was implied by tutorial text, not re-run here.
- The matrix itself may drift: `docs/production/support-matrix.json` is being
  edited by a parallel task. Cell ids (not line numbers) are cited so a
  reordering does not invalidate the page, but a status change does.
- Qualification remains `pending` with `release_evidence: null`; no page claims
  otherwise.

## Link evidence

`quality/roadmap/evidence/REL-06/link-check.txt`

First run found one break — `docs/user/index.md:4: directory without index.md:
../production/` — fixed by unlinking the bare directory. Final state:

```text
checked 47 relative links, 0 external skipped, 0 broken   (exit 0)
Ran 4 tests in 0.008s — OK                                (exit 0)
```

Commands:

```bash
python3 docs/user/check_links.py
python3 -m unittest docs.user.tests.test_check_links -v
```

The checker resolves relative paths from the linking file, requires a matching
GitHub-style slug for `.md` anchors, skips fenced blocks and external schemes, and
rejects a directory link without `index.md`.

## Limits

- Link check proves resolution, not prose accuracy.
- No Android journey, archive round-trip, Lua or plugin run was executed; those
  pages stay marked unverified and a device pass should follow before release.
- `docs/production/support-matrix.json` was read once; the support page must be
  re-checked if that task lands different statuses.
- No CI registration: `tools/` was out of scope, so the checker is not wired into
  the workflow.
