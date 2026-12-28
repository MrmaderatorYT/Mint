# Headless and SDK contracts

This page states what automation may rely on: the `mint_headless` grammar and
exit codes, the script DSL, the batch runner, the merge tool, Lua and the plugin
SDK. It is the contract other tools can build on.

Status of this page: `verified here` for the CLI grammar, error strings and exit
codes below; the plugin ABI text is `documented from source headers`, since no
plugin was loaded while writing.

The [version 1 JSON Schema](../production/automation-v1.schema.json) covers
four automation reports. Individual listings, pseudo-C, comments and
diagnostic text are for people and can change.

## Automation compatibility

| Report | Version field | Decision |
| --- | --- | --- |
| `mint_headless INPUT json` | `schema` | Inspect `completeness.state` for discovery. A successful export says nothing about decompilation of individual functions. |
| `mint_headless INPUT completeness ADDRESS` | `schema` | Inspect `state`, `usable` and the per-analysis `entries` for this decompilation. |
| Batch `report.json` | `schema_version` | Inspect each job's `status`, `exit_code` and, for decompilation, `analysis_status`. |
| Merge preview or publication | `schema_version` | Inspect `ready`, `conflicts` and `published`. A successful preview leaves files untouched. |

Require integer version 1 and the fields for the intended report. Ignore
unknown optional fields. Removing a required field, changing its type,
meaning or units, or extending a closed status set requires a new schema
version. Reject unknown versions and unknown outcomes. A legacy
`completeness` response without a version predates this contract.

Standalone commands with valid arguments produce one UTF-8 JSON document.
Malformed symbol or annotation bytes are replaced by U+FFFD. Native
addresses are unsigned decimal integers up to 2⁶⁴−1. Parse them without
conversion to floating point. Batch command addresses and merge row
addresses use hexadecimal strings. Native functions are ordered by entry.
`calls` lists zero-based function indices and `exitsTo` lists addresses,
both in ascending order. Annotations use address then kind. Batch results
follow input order regardless of completion order. Timings, new attempt
names and human descriptions can vary.

The analysis states are `complete`, `partial`, `unsupported`,
`budget-exhausted`, `cancelled` and `error`. Only the first two are usable.
The analysis, profile, cell and contract identify the scope of a verdict
in the [support matrix](../production/support-matrix.json). Input failures
before analysis carry `error_code` and an unlisted scope. Native export
failure returns 1, or 130 for cancellation. A completed `completeness`
query exits 0 even when the answer is `error` for a missing function.
Invalid command syntax, mixed script output and failures before a batch
or merge report exists are outside the single-document contract.

## Native analysis budgets

`summary` shows bytes, functions, instructions, CFG edges and ELF table
entries used against their limits. Diagnostics also list limits for work
that runs on demand. A limit applies to its own unit of work.

| Resource | Default scope and limit |
| --- | --- |
| Input file | 3 GiB per mapping |
| ELF32 and ELF64 tables | 4,000,000 symbols and 8,000,000 relocations per image, including expanded relocation entries |
| Decompression | 256 MiB for the selected ZIP entry, 128 MiB in total for compressed DWARF sections, 16 MiB for Mach-O chained names |
| Discovery | 200,000 functions, 4,000,000 decoded instructions, 8,000,000 normal and exception CFG edges per graph build across all functions |
| Address discovery | 24 outer iterations, with conservative fallback if the proof does not settle |
| SSA construction | 4,000,000 operand, clobber, return and phi links per function. The three liveness matrices together may use 96 MiB |
| SSA fixed points | 4,096 rounds each for liveness and alias simplification |
| Interprocedural type recovery | Depth 16 and at most 64 rounds per recursive component |
| Native output | 64 MiB per discovery JSON document or pseudo-C body. Failure diagnostics remain available separately |

When a limit cuts ELF parsing or discovery short, `json` reports
`budget-exhausted` even if the retained functions are complete. A graph that
exceeds its edge budget is rejected. If output exceeds the native byte
budget, Mint returns a diagnostic instead of a truncated document or body.
Optional type evidence that did not converge is withheld and reported
as a limitation. The batch runner applies its own per-stream and
resident-memory checks independently.

## Invocation

```text
mint_headless INPUT [options] [COMMAND ...]
```

| Option | Meaning |
| --- | --- |
| `--project PROGRAM` | Attach the durable Program overlay. Required for Program edits; created if absent. |
| `--raw ARCH BASE ENTRY` | Treat INPUT as a raw mapping with this architecture, base and entry. |
| `--raw-endian little\|big` | Data byte order for `--raw`; requires `--raw`, rejects `--macho`. |
| `--macho ARCH` | Select a Mach-O slice explicitly. |
| `--script FILE` | Run the line DSL from FILE. |
| `--lua FILE` | Run a Lua script (one per invocation). |
| `--allow-edits` | Permit comparison transfer and plugin-supplied edits. |
| `--accept-candidates` | Take the manual-candidate rows a `compare-preview` offered. Off by default: they stay offers. |
| `--plugin PATH` | Load a native plugin; repeatable, loaded before architecture resolution. |
| `--trust-native` | Trust native plugins (they are not sandboxed). |

Options must follow INPUT. `--bogus` in the input position is read as a path and
fails as `io-error: open --bogus`.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Command completed and produced a usable result. |
| 1 | Failed command, analysis `error`/`unsupported`, bad input, I/O error, or an explicit refusal. |
| 2 | Usage error: no arguments. |
| 130 | Cancelled (`kCancelled`). |

Errors are one line on stderr, prefixed `mint_headless:`, with a stable code
(`bad-format:`, `io-error:`, `not-found:`, `unsupported:`, …). Diagnostics from
the engine (`I/MintCore: …`) also go to stderr. Stdout carries only results.

`decompile` exits 0 for a complete or partial result. Use
`completeness ADDRESS` to distinguish them without parsing pseudo-C.

## Commands

Read commands: `summary`, `functions`, `listing ADDRESS`, `decompile ADDRESS`,
`completeness ADDRESS`,
`ir ADDRESS`, `cfg ADDRESS`, `refs ADDRESS`, `xrefs ADDRESS` (callers and
callees of a function), `provenance ADDRESS`, `search QUERY`,
`strings [ADDRESS]` (all strings, or those that a function uses), `types`,
`types-c`, `prototypes`, `abi ADDRESS`, `locals ADDRESS`, `layouts ADDRESS`,
`signatures`, `cxx`, `dwarf`, `source ADDRESS`, `source-map ADDRESS`, `source-text ADDRESS [CONTEXT]`,
`source-lines FILE:LINE`, `source-roots`, `json`, `diff PATH`.

Program commands: `type DECLARATION`, `erase-type NAME`, `import-library PATH`,
`import-debug [ack-unverified] PATH`, `local ADDRESS ID NAME TYPE`,
`local-clear ADDRESS ID`, `accept-layout ADDRESS ID [NAME]`,
`source-root FROM TO`, `edit ADDRESS KIND VALUE`, `undo`, `redo`,
`reanalyze`, `asm-preview ADDRESS SOURCE`, `asm ADDRESS SOURCE`,
`export-patched NEW_PATH`.

Tracking: `compare-open PATH`, `compare-project PROGRAM`,
`compare-confirm ADDRESS TARGET`, `compare-save PATH`, `compare-load PATH`,
`compare-diff`, `compare-preview`, `compare-apply`.

Extensions: `plugins`, `plugin-unload ID`, `plugin-run NAME ARGS`, `debug-connect ADDRESS PORT
rsp|dap [ack-plaintext]`, `debug ACTION [A] [B]`.

Addresses are decimal or `0x`-prefixed hexadecimal, unsigned 64-bit. A command
line is capped at 64 KiB.

There is **no interpreter command**: `native_ir_execution` is a host test
harness, not a headless action. `interp` fails with `unknown command: interp`.

## Script DSL

One command per line, `#` starts a comment, blank lines are ignored. Scripts are
fail-fast: the first failing command stops the run and is reported with its line
number. Earlier commands stay committed and undoable — there is no rollback.

- At most 10,000 command lines (error beyond that).
- A failing command aborts the whole run; post-processing after the loop is
  skipped.
- `--project` is mandatory for any Program edit:

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so edit 0x4760 comment noproj
mint_headless: io-error: open a persistent project first
```

- `--allow-edits` is required for `compare-apply`
  (`comparison transfer requires --allow-edits`) and for plugin edits. It is not
  required for the ordinary `edit`/`asm`/`type` commands.
- `--accept-candidates` applies the rows `compare-preview` reported as `manual
  candidate`, i.e. names bound to a manually confirmed pair whose code is not
  proved at that address. Without it such a row is previewed only. Types and
  patches never follow an approximate pair; they need their own proof and
  otherwise appear as conflicts.
- Without `--project`, the session mutates in memory only and `export-patched`
  still writes its independent copy.

## Batch runner

`tools/mint_batch.py` schedules read-only analyses with no shell interpolation.
It creates no persistent Programs and loads no plugins, so a job cannot edit or
save.

```bash
python3 tools/mint_batch.py input.so other.so --tool ./build/hosttest/mint_headless \
  --output results --jobs 2 --timeout 300 --command json
```

- Report: `schema_version: 1`, input-ordered, absolute inputs, relative
  artifacts, `status` ∈ `ok|failed|timeout|cancelled|output_limit`, `exit_code`,
  elapsed seconds, and `analysis_status` for `decompile`.
- Two usable statuses exist for decompilation: `complete` and `partial`. Both
  are `ok`; unusable output is retained as diagnostics.
- Runner exit: 0 all usable, 1 any non-usable, 2 CLI error, 130 cancelled.
- Bounds: `--jobs` 1–64, finite positive per-input `--timeout` (default 300 s),
  64 MiB per stream (`--max-output-bytes`), `--input-list` up to 32 MiB /
  100,000 entries, a 256 MiB `diff` comparison budget.
- On macOS and Linux, `--max-memory-bytes` defaults to 1 GiB per tool.
  A supervisor samples the tool's resident memory every 20 ms and checks
  the OS peak on exit. A breach stops the process group, keeps partial output
  and records `status: failed`, `limit: memory` and `peak_memory_bytes`.
  Sampling allows brief overshoot. It does not impose a hard allocation
  ceiling or sum concurrent jobs and helper processes. Other POSIX hosts
  reject this option and report `max_memory_bytes: null`.
- Each job gets its own POSIX process group. A separate supervisor stops the
  group when its leader exits, the job reaches a limit or the runner closes
  its control pipe. The OS closes the pipe even if the runner receives
  SIGKILL. The timeout also covers draining inherited stdout and stderr.
  Use tools that keep helpers in the same process group. A helper that
  detaches, or killing the supervisor itself, falls outside this guarantee.
- For `--resume`, repeat the ordered inputs, tool path, command, mapping,
  address, timeout, memory and output limits. You can change `--jobs`. A mismatch or
  invalid checkpoint leaves the previous report in place.
- Only successful jobs qualify for reuse. The runner checks SHA-256 and file
  identity for each input, executable, runner module and adjacent engine
  library. It also checks the working directory, environment and both output
  streams. Replacing an input with an identical copy triggers a new attempt.
- After all workers finish, the runner checks completed and reused results
  again. If a later job changed an earlier input or artifact, that row fails
  with no artifact links. An engine change invalidates the whole batch.
  Keep the files stable and run again with `--resume` to retry failed rows.
- A per-directory advisory lock blocks concurrent runners; the runner needs
  POSIX file locking. Keep inputs on stable local storage.

## Annotation merge

`tools/mint_merge.py BASE OURS THEIRS` merges **MINTPR04** overlays three-way.
Preview is the default; `--output` publishes a new Program and never replaces an
existing file (hard links required). Exit 0 ready/published, 1 conflict, 2
invalid input. All source identity and structural context must agree; conflicts
keep base/local/incoming values in the JSON report and block the whole
publication. Bounds: 16 MiB and 100,000 records per Program.

Reopen a merged Program with its original input so the native engine validates
it. Source identity is not authentication.

## Lua

Embedded Lua 5.5.1, bounded allocator, instruction/call/output budgets, 256 KiB
script limit, text source only. `os`, `io`, `package` and `debug` are absent, as
are file, process and network APIs and bytecode loading. Scripts are read-only
unless the CLI invocation includes `--allow-edits` or you select **Allow Program
edits** in Android's script dialog. The grant applies to that invocation.

`mint.functions()`, `mint.decompile(address)` and the rest of the text API mirror
the commands; addresses are hex strings preserving 64 bits. Use
`mint.architectures()` to print the valid `--raw` identifiers. Cancel an active
script with Ctrl+C in the CLI or **Stop** in Android. Cancellation takes effect
at the next runtime check. Confirmed edits are individual Program transactions
and remain available to Undo after cancellation or a runtime error.

## Plugin SDK

The headers are `mint/plugin/sdk.h` and `mint/plugin/architecture_sdk.h`, with C
fixtures under `app/hosttest/fixtures`. The [C SDK contract](../production/c-sdk.md)
describes host negotiation, borrowed data, threading, cancellation and failures.

- `--plugin ABS`: a preview only. The library is validated, the rights it would
  get are printed and nothing is registered. `--plugin ABS --trust-native`: the
  explicit grant. Plugins are **unrestricted native code**. They run in the app
  process, can reach private projects and the network, and are not a malware
  boundary. Trust is per load, so an unloaded or previewed plugin is untrusted
  again; `plugin-unload <id>` revokes a command/pass/observer plugin and says why
  a decoder/lifter cannot be revoked.
- ABI1 decoder extensions stay supported; ABI2 adds bounded semantic fragments
  plus copied register/calling-convention descriptors. A malformed fragment falls
  back to an explicit intrinsic rather than publishing partial IR.
- ABI2 can also register explicitly invoked passes and lifecycle observers;
  observer failures are diagnostics, not discarded edits.
- External architecture IDs disable derived-cache reuse.
- Android 10+ has a separate isolated-service command mode: one invocation, fresh
  analysis, no Program/annotations/patches/debug state sharing, no automatic
  fallback to trusted loading, 60 s caller deadline. The deadline bounds the
  wait; it is not a CPU quota. This mode covers commands only — observers,
  passes, decoders and lifters always run in the trusted process.

Compile plugins against the host or device ABI they will run on.

## Reproducing the contract checks

The headless and batch suites are part of the host build:

```bash
cmake --build build/hosttest --target mint_headless
ctest --test-dir build/hosttest -R '^(headless_summary|headless_script|headless_batch|automation_json_contract)$' --output-on-failure
python3 app/hosttest/batch_test.py
python3 app/hosttest/merge_test.py
```
