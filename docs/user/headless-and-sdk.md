# Headless and SDK contracts

This page states what automation may rely on: the `mint_headless` grammar and
exit codes, the script DSL, the batch runner, the merge tool, Lua and the plugin
SDK. It is the contract other tools can build on.

Status of this page: `verified here` for the CLI grammar, error strings and exit
codes below; the plugin ABI text is `documented from source headers`, since no
plugin was loaded while writing.

Stability: bounded preview. Exit codes and the command names are the stable
part; individual command output is text for humans and may gain lines. The
engine does not yet promise a versioned output schema beyond `schema: 1` on the
JSON/batch/merge reports.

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

Exit 1 with usable partial text is deliberate: `decompile` on a partial function
prints the code, the `partial` header and **exits 0**; only
`unsupported`/`budget-exhausted`/`error` exit non-zero. Automation that needs to
distinguish the two reads the status header.

## Commands

Read commands: `summary`, `functions`, `listing ADDRESS`, `decompile ADDRESS`,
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
- `--resume` reuses only jobs whose inputs, tool, adjacent engine library,
  runner, environment, working directory and artifact hashes still match.
  Invalid checkpoints are rejected without replacing the report.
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

Headers: `mint/plugin/sdk.h` and `mint/plugin/architecture_sdk.h`, with C
fixtures under `app/hosttest/fixtures`.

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
ctest --test-dir build/hosttest -R '^(headless_summary|headless_script|headless_batch)$' --output-on-failure
python3 app/hosttest/batch_test.py
python3 app/hosttest/merge_test.py
```
