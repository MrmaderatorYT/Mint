# SCOPE-06 evidence — matrix and limits in docs and on open

Task: show the support matrix and its limits in the documentation and when the corresponding format is
opened; the UI must not call partial support complete.

Revision of the work tree at the time of writing: local `main` with the changes below uncommitted.

## What the UI does now

One resolution, three surfaces, one wording source (`docs/production/support-matrix.json`):

| Surface | Where | String |
| --- | --- | --- |
| Open / import result | Log pane after every successful open, raw import, Mach-O slice and archive restore | `ws_support_log` = `Support matrix: %1$s`, then the full block from `SupportMatrix.details` |
| Persistent status line | `support_status` under the title, always visible while a file is open, tap opens the block as a dialog | `ws_support_status` = `Support: %1$s`; dialog title `ws_support_title`; content description `ws_support_open` |
| Docs page | `docs/production/support-matrix.md` | maps each cell status and field to what the screen shows |

Cell identity in the status line and the log: `<format> · <ISA> · <byte order> · <ABI>… · cell
<profile> (<scope>)`. Statuses come from `status_contract`, limits from the capability of each
operation; both are quoted character for character. A cell can therefore carry a `production` line and
an `experimental` line at once and the UI keeps them apart.

Fallbacks:

* no row (plugin decoder, unlisted tuple): status line ends `no matrix row`, block starts with
  `row_contract.default` (`...are unsupported...`, exact) plus the `unsupported_tuple` limit;
* asset unreadable: `ws_support_unavailable` (`Support matrix unavailable (%1$s). The support status of
  this file is unknown here.`) — no assumed status.

## Rendered samples (from the committed file, same order as `SupportMatrix.OPERATIONS`)

`elf64-a64-le` — production cell, experimental `interpreter`:

```text
Support matrix: ELF64 · aarch64 · little · aapcs64 · cell elf64-a64-le (production_1_0)
ELF64 · aarch64 · little · aapcs64 · cell elf64-a64-le (production_1_0)
production: Required for 1.0 within the limits of the cell. The exact release candidate must pass the mapped tests and acceptance journeys.
experimental: Available within the stated bounds. It is outside the required 1.0 operations for this format, ISA, data byte order and ABI.

load [production]: Little-endian ET_EXEC and ET_DYN, ... (limit text verbatim)
...
interpreter [experimental]: Native host test harness for modeled IR semantics. No general Android workspace/headless emulation action, ...
```

`pe32plus-a64` — BLK-06 boundary now on screen:

```text
Support matrix: PE32+ · aarch64 · little · windows-arm64 · cell pe32plus-a64 (secondary)
...
typed_abi_storage [unsupported]: PE32+ loader accepts ARM64; the Windows64 ABI matcher is x86-64 only. Generic AAPCS64 storage does not establish a Windows ARM64 ABI.
```

`PE32` + `aarch64` — no row:

```text
Support matrix: PE32 · aarch64 · no matrix row
Unlisted format/ISA/byte-order tuples and unlisted typed ABI semantics are unsupported. An accepted container or instruction stream does not imply its ABI is modeled.

Unsupported format/ISA/byte-order combination. Refuse the input or require an explicitly supported loader/mapping.
```

## Changed files

* `app/src/main/java/com/ccs/mint/ui/SupportMatrix.java` (new) — asset parse, triple resolution, exact text.
* `app/src/main/java/com/ccs/mint/ui/WorkspaceActivity.java` — `loadSupport`, status line, dialog, log block, reset on a new open.
* `app/src/main/res/layout/activity_workspace.xml` — one `support_status` row under the title, no other restyle.
* `app/src/main/res/values/workspace_strings.xml`, `app/src/main/res/values-uk/workspace_strings.xml` — five `ws_support_*` strings.
* `app/build.gradle`, `gradle/libs.versions.toml` — asset copy + `org.json` for unit tests.
* `docs/production/support-matrix.md` (new) — surface-to-cell map, status wording, worked cases.
* `app/src/test/java/com/ccs/mint/ui/SupportMatrixTest.java` (new) — six tests.

`docs/production/support-matrix.json` is unchanged by this task; in this working tree it already carries
the SCOPE-04/05 rework (another task's edit), and both the verifier and the tests below read the current
content: `python3 tools/mint_verify_support_matrix.py` reports `48 target tuples, 528 operation cells`.

## Commands and results

```text
./gradlew :app:compileDebugJavaWithJavac
  → BUILD SUCCESSFUL (only the pre-existing SDK XML and deprecation notes)

./gradlew :app:testDebugUnitTest --tests 'com.ccs.mint.ui.SupportMatrixTest'
  → 6 tests, 0 failures

./gradlew :app:testDebugUnitTest
  → BUILD SUCCESSFUL (whole module unit suite)

./gradlew :app:mergeDebugAssets
  → BUILD SUCCESSFUL; app/build/intermediates/assets/debug/mergeDebugAssets/support-matrix.json is
    byte-identical to docs/production/support-matrix.json (sha1 b0f6c184c36f82b79f160116b2e423b2382f0df3)

python3 tools/mint_verify_support_matrix.py
  → Support matrix: 48 target tuples, 528 operation cells
```

## Test semantics

* positive: production row `elf64-x64` renders the file's `production` sentence, its `load` limits and
  the cell text;
* negative — production is not full: `elf64-a64-le` must also render the `experimental` sentence and
  the `interpreter` bound; the `pe32plus-a64` status line must not contain `complete` or `full`;
* negative — unsupported ABI: `pe32plus-a64` `typed_abi_storage` is `unsupported` with limit text
  containing `x86-64 only`;
* negative — no guess for unlisted `PE32`/`aarch64`: `resolve` returns null, the block keeps the default
  clause and the status line says `no matrix row`;
* ISA alias (`arm64` → `aarch64`) and byte order (`big` selects `elf64-a64-be`, no big x86 row);
* per-operation statuses stay separate inside one `production_1_0` row (`raw-x64`).

Each assertion reads `docs/production/support-matrix.json` itself, so rewording the matrix fails the
test instead of leaving a stale UI sentence.

## Compilation-only

No device or emulator was available. Not exercised at runtime: the actual AssetManager read, the log
append, the dialog and the layout of the status line on a real screen. The parsing, resolution and
rendering logic is covered by the JVM tests above; the asset path is proven only as far as
`mergeDebugAssets` producing an identical file.

## Limits

* The status line shows the image-level cell. Per-function declarations, explicit prototypes and debug
  imports keep their own status in the existing decompilation status line and diagnostics dialog.
* The block is plain text with no per-operation filter and no standalone export.
* The asset copy is generated; a build that skips `preBuild` (unusual) would ship without the asset and
  the UI would show the unavailable text.
* `README.md` still carries the BLK-06 PE32+ grouping sentence; the screen now contradicts it correctly,
  and the README row is left to the documentation owner.
* `docs/production/support-matrix.json` is dirty in this shared tree (SCOPE-04/05). The asset copy takes
  the working file, so the shipped text follows it; no cell text is stored in Java.
