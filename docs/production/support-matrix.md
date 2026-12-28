# Support matrix in the workspace

[`support-matrix.json`](support-matrix.json) is the only source of support status and limits. This
page does not restate the cells; it maps each cell field to the place in the app that shows it, so a
reviewer can check that the workspace quotes the file and does not round it up.

The rule in one line: the app shows the status token and the limit sentence of the resolved
operation, verbatim, and a cell is never described as complete because some of its operations are
`production`.

## Resolution

| Input | Resolved from | Code |
| --- | --- | --- |
| Format | `format=` of the engine image summary (`ELF64`, `ELF32`, `PE32`, `PE32+`, `Mach-O64`, `Mach-O32`, `raw`, `DEX`, `APK`) | `WorkspaceActivity.loadSupport` |
| Target ISA | `arch=` of the image summary; `arm64` is the engine spelling of the matrix's `aarch64` | `SupportMatrix.normaliseIsa` |
| Data byte order | `Data byte order:` of the engine memory map; raw imports use the explicit `:be` configuration instead | `WorkspaceActivity.loadSupport` |
| Row | first profile whose `format`, `target_isa` and `byte_order` all match | `SupportMatrix.resolve` |
| Operation status and limits | `profile.operations[operation]` → `capabilities[capability]` | `SupportMatrix.details` |
| No row | `row_contract.default` and `default_operation_capability` (`unsupported_tuple`) | `SupportMatrix.details(null)` |

A plugin decoder or a tuple the matrix does not list therefore has no row, and the app says so
instead of borrowing a neighbouring cell. A decoder plugin also never upgrades a cell: the cell
still describes the built-in decoder, and the trust contract for the plugin that replaces it lives
in the [security model](security-model.md#trusted-native-extensions-and-isolated-commands).

## Surfaces

Three places carry the cell. All three use the same resolved row, so they cannot disagree.

1. **Open and import result.** Every successful open, raw import, Mach-O slice selection and project
   archive restore appends the full block to the Log pane:
   `Support matrix: <cell> · cell <profile> (<scope>)` followed by one line per operation. The block is
   produced once, off the UI thread, after the image is open.
2. **Persistent status line.** The line under the title reads `Support: <format> · <ISA> · <order> ·
   <ABI>… · cell <profile> (<scope>)`. It is `ws_support_status`, is announced as a live region, and
   stays visible while any pane is shown. Tapping it opens the same block as a dialog
   (`ws_support_title`). A failed asset read shows `ws_support_unavailable` and never an assumed
   status.
3. **This page.** The table below is the contract for what each status looks like on screen.

## What each status looks like

| Cell status | On screen |
| --- | --- |
| `production` | The literal token `production`, then `status_contract.production` verbatim: *Required for 1.0 within the limits of the cell. The exact release candidate must pass the mapped tests and acceptance journeys.* Production is a requirement on a release candidate, not a claim that the current build passed. |
| `experimental` | The literal token `experimental`, then `status_contract.experimental` verbatim: *Available within the stated bounds. It is outside the required 1.0 operations for this format, ISA, data byte order and ABI.* The operation line repeats the specific bound. |
| `unsupported` | The literal token `unsupported`, then `status_contract.unsupported` verbatim: *The operation or named ABI semantics are unavailable for the cell. Unlisted combinations are unsupported by default.* |

Because the sentences come from the file, a cell can hold both `production` and `experimental`
lines at once. For example `elf64-a64-le` is `production_1_0`, but its `interpreter` cell is
`experimental` and reads *The native host harness runs modeled IR with step, call and temporary limits.
Imported maps enforce data permissions and check each instruction address for execution…*
The [interpreter contract](interpreter.md) describes its stop reasons and host assumptions.

## Worked cases

### PE32+ ARM64 keeps its unsupported ABI visible

`pe32plus-a64` is `secondary`. Loading and browsing are `experimental`, while `typed_abi_storage`
resolves to `windows_arm64`, whose status is `unsupported` and whose limit reads *PE32+ loader accepts
ARM64; the Windows64 ABI matcher is x86-64 only. Generic AAPCS64 storage does not establish a Windows
ARM64 ABI.* This is the support boundary named in BLK-06 and it appears in every surface, not only in
this page.

### A production row with experimental operations

`raw-x64` is `production_1_0` for `load`, `listing`, `cfg`, `lift` and `decompile`. `assembler`,
`patch_export`, `interpreter`, `external_debug` and `debug_import` are `experimental`. The status
line names the cell, and the operation lines keep the two apart; nothing in the UI says the row is
supported as a whole.

### Dalvik is outside the 1.0 contract

`dex-dalvik` and `apk-dalvik` have scope `outside_1_0`. Their operation lines show `experimental` for
loading, listing, flow and pseudo-C and `unsupported` for interpreter, typed ABI, assembler, patch
export, debug import and external debug. The status line therefore shows a named cell with an
`outside_1_0` scope rather than an implied contract.

### Unlisted tuple

A combination with no row prints `no matrix row` and the default clause *Unlisted format/ISA/byte-order
tuples and unlisted typed ABI semantics are unsupported. An accepted container or instruction stream
does not imply its ABI is modeled.* plus the `unsupported_tuple` limit text.

## Keeping it honest

* The APK asset is a build copy of the JSON, not a second matrix: `:app:copySupportMatrix` copies
  `docs/production/support-matrix.json` into generated assets and `preBuild` depends on it. The copy
  has the same bytes.
* `app/src/test/java/com/ccs/mint/ui/SupportMatrixTest.java` reads the committed JSON and asserts that
  the rendered text contains the file's own `status_contract` sentence and capability `limits`
  character for character. It covers a production cell, an experimental operation inside a production
  cell, the unsupported Windows ARM64 ABI, an unlisted tuple, ISA aliasing and byte-order selection.
  A rewording of the matrix fails the test instead of shipping a stale UI.
* `app/hosttest/contract_mirror_test.py` keeps the engine's own row mirror equal to the JSON; this
  page and the workspace follow the same file from the other side.

## Visible boundary

* The status line is a property of the open image. Per-function declarations, explicit prototypes and
  debug imports keep their own status in the decompilation status line and diagnostics dialog
  (`ws_decompile_status_line`, `ws_decompile_scope`); the two are read together.
* The block is text in the Log pane and in a dialog. There is no filter by operation and no export of
  the block on its own.
* The screens were not restyled beyond this text; the status line adds one row under the title.
