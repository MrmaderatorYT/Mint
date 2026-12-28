# Mint security model for 1.0 qualification

Mint protects the user's original input, confirmed Program edits, app-private files, and the integrity of analysis and exports. Untrusted input can include a hostile binary, corrupt debug information, a project file or archive, or a malicious debugger response. An explicit grant to import a file authorizes reading that file. It does not authorize loading executable extensions, following paths from the file, or contacting a server.

| Surface | Trust boundary and required behavior | Qualification evidence |
| --- | --- | --- |
| Binary and debug parsers | Treat offsets, lengths, permissions and counts as untrusted. Validate file-backed bounds and cap decompression. Debug metadata may name files but sidecars require an explicit selection and identity checks. Opening a binary must leave the original bytes intact. | Loader, DWARF, PDB and archive CTest suites plus the open contract suite below, and seven opt-in coverage-guided fuzz targets (loader/container, DWARF, PDB, archive, project, protocol, stateful) with declared time/RSS/input limits, committed seeds and a replaying regression set. Only the smoke pass is done; the per-surface RC campaigns remain required. |
| Program state, import and archives | Accept only validated user state tied to source identity. Publish edits or restored projects atomically. Derived caches may be discarded and cannot override user data or validated analysis. Imported paths must stay within the documented archive schema. | The sanitized state suite tests interrupted writes, ENOSPC, invalidation and cache recovery. Android lifecycle and full upgrade coverage are separate requirements. |
| Lua scripts | Grant capabilities explicitly for the invocation and bound execution. Script metadata from an input cannot execute automatically. A rejected edit must leave Program state consistent. | Lua host contract tests and an Android permission-flow check on the qualified artifact. |
| Native extensions | Two modes with separate guarantees. Trusted native code is unrestricted, in-process, runs with the app's privileges, is granted per loading call, is previewable without registration and revocable. Android isolated commands are a separate UID process over Binder for one command on the original binary and a plugin copy; that mode covers commands only, is single-use, takes exactly one descriptor per side and reports cancellation, death and the deadline as failures. | Host SDK suites for preview, refusal, unload, hook-derived rights text, throwing hooks and registry overlap; `SandboxCallTest` for the one-use, one-response and one-deadline rules; device instrumentation for descriptor count and read-only re-check, cancellation, process death and deadline behaviour. A waiting deadline is not a CPU or RAM quota, and no hard CPU or RAM limit exists at any boundary. |
| Debugger transport | Require explicit backend and connection. Treat socket input as untrusted. Keep target process, architecture and address mappings bound to the active connection. Every target generation (process switch, exec/exit, reconnect, protocol failure) drops the previous image mappings and exact register layout; an address mapped in an older generation reports staleness instead of resolving against the new target. Remote connections require explicit plaintext acknowledgement. | Native protocol tests, JVM loopback and qualification against real supported backends. |
| Exports and diagnostics | Export only the selected content to the chosen destination. User exports may contain binary data, names and notes. A support report is structural by default: every further field is a separate, visible opt-in, paths are reduced to markers and log size is capped. See [the field classification](security-model.md#diagnostic-export-field-classification-and-opt-in-contract). | Verify destination failure, source preservation and privacy behavior on the release artifact. The host half is `tools/tests/test_mint_diagnostic.py`, which scans a default export and a fully opted-in one; `SEC-07-diagnostic-export.md` records the mutation checks. The on-device export action does not exist yet. |

## What opening a file decides, and what it does not

`Session::openPath`, `openFd`, `openRawPath`, `openMachOPath` and `Session::attachProject` are the
boundary this section is about. Opening is a decision about *one* set of bytes; it is not a request
to run, extend or connect.

Guaranteed by the open path itself:

- **Nothing executes.** `open*` loads and parses only. Analysis is a separate `analyze()` call, and
  the interpreter never starts on its own, so a transferred first page of code does not become a
  program counter. `attachProject` re-analyses only when the session was already analysed.
- **Nothing is loaded.** No native plugin is loaded and no architecture bridge is consulted on
  open; a Project never re-loads the plugins a previous process had (that is SDK-03's recovery
  path). Without a plugin the built-in Capstone decoder is used, and a failed open says so instead
  of reaching for an extension.
- **No socket.** The debugger transport stays `kDisconnected` across open and attach. A connection
  is only created by `connectDebugger`.
- **No path from inside the file is read.** Every embedded path is a *suggestion*:
  `.gnu_debuglink`, `.note.gnu.build-id`, PE `RSDS` PDB paths, `DT_NEEDED` entries and the
  `DW_AT_comp_dir` folded into DWARF source rows. Content comes from the file's own sections, and
  the report states that in its own warning text. The only file the open path touches beyond the
  chosen one is `<project>.debug`, and that name is Mint's own convention for the project the user
  chose, not a name taken from the input; it is identity-checked by input SHA-256, digest and
  checksum before adoption.

`Session::debugPathSuggestions()` is the user-facing half. For each suggestion it reports the
verbatim bounded name, a lexically normalised candidate, and the reason the candidate is not
anchored. Resolution is lexical only: `.` and empty components collapse, `..` pops, and the result is
anchored to the chosen input's directory only when it is neither absolute nor has climbed out of it.
Empty components can therefore not turn `a//b` into a different file, and an embedded
`../../outside/x.debug` is reported as escaped instead of being silently resolved into the project
root. A name over 512 bytes is kept but left unresolved. `exists` is one `stat` of the normalised
text — never an `open`, never a parse, so an existing suggestion stays unread. When the user does
take one, the normal `importExternalDebug` identity checks apply and a mismatch is still fatal.

Explicit non-promises, so the boundary is not read wider than it is:

- Suggestions are a *hint list*, not a search. Mint does not scan `PATH`, `DT_RUNPATH`, `/usr/lib/debug`
  or a configured symbol server, and `exists` on a build-ID suggestion is a `stat` of the canonical
  `/usr/lib/debug/.build-id/...` spelling only.
- Symlinks are not resolved, so a resolved candidate is lexical and can still point at a different
  file than its text suggests. `openFd`/SAF imports have no directory at all, and their relative
  suggestions are marked process-relative.
- `exists` for an escaped suggestion is a `stat` of the normalised remainder, which is meaningful
  only against the caller's own anchor.
- No automatic read means no automatic *correlation*: a suggestion whose file partially matches is
  still the user's call, and nothing here proves a suggested object belongs to this build beyond the
  identity checks the import itself performs.
- Opening does not imply a sandbox. A plugin loaded into the session still runs with app privileges,
  and parser memory safety is what the fuzz campaigns measure, not what this rule establishes. The
  [extension trust boundary](#trusted-native-extensions-and-isolated-commands) describes what loading
  does and does not contain.

Regression suite: `app/hosttest/security_open_main.cpp` (`security_open_contract`). Every fixture is
built from bytes in the test, so it needs no compiler and no corpus. It pairs each rule with a
negative case: a valid, readable, existing sibling that must stay unread until it is explicitly
imported, an unreadable sibling that must not fail the open, a `../../` name, an absolute name, `//`
and `./` noise, an over-long name and an empty one.

## Project files in Documents/Mint

A project file (`Documents/Mint/<name>.mintproj`) leaves app-private storage on purpose. Two things
follow from that.

**What is in it is readable outside of Mint.** It holds the original binary, the edits and the derived
analysis in the clear. Every app with access to files, a computer on the USB port and everybody who
gets the file can read them. Mint does not encrypt or sign it, and the user guide says so. A project
file reaches another app only when the user shares it: `FileProvider` serves `Documents/Mint/` and
`cache/shared-projects/`, is not exported, and grants one URI at a time for reading.

**What is read from it is untrusted.** A file of the folder is no more trusted than one from the
document picker, because other apps and a computer can replace it. Both take the path of an archive:
exact member names, bounds before and during inflation, hashes, end records, native validation, and
publication as a new private project. The hashes find accidents, not a forgery, since whoever writes
the file writes the manifest too.

The new member is `analysis.mint`. Until 0.9 a saved analysis came only from Mint itself; now it can
come from anybody, with a checksum and a dependency identity that fit. It stays a proposal:

- `AnalysisCache::load` bounds every count by the bytes that are left and refuses unknown values;
- `CodeAnalyzer::restore` decodes every instruction again from the bytes of the opened binary and
  compares it, computes the function boundaries itself, and checks modes, ranges and decided branches;
- `Session::restoreAnalysisCache` requires mapped sources and dependencies of references;
- everything else is discarded, and the program is analysed again.

A forged analysis that passes can still say something wrong: an invented callee, a wrong name for a
function without a symbol or a made-up warning. It cannot change the binary or the edits, and it runs
nothing. **Discard analysis cache** and **Reanalyze** replace it. `program_cache` changes every byte
of a small saved analysis, and several bytes at random, with a repaired checksum. Under ASan/UBSan it
opens the project with each one that passes the checks, and with a sample of the refused ones, reads
all views and compares the edits.

Published builds must follow the [release provenance procedure](../../README.md#release-signing). The [roadmap](../../now-to-production-roadmap.md#10-security--недовірені-файли-та-extensions) defines the minimum campaign length, separate stateful run, and review of findings. Short smoke runs exercise target wiring and seed handling.

## Trusted native extensions and isolated commands

Two modes, two contracts. They are deliberately not the same thing, and neither one is a
sandbox.

**Trusted native.** Loading is a decision per library, not a property of the file or of the
project. `PluginManager::load(path, false)` is a *preview*: the library is opened, its entry
point and descriptors are validated, the rights it would receive are generated, and then it is
closed again with **nothing registered** — no command, no pass, no observer, no decoder, no crash
record entry. `load(path, true)` is the explicit grant and registers the same hooks. Running a
command or pass that is only previewed is refused with "previewed only", not "unknown command",
so the missing step is named.

What the grant buys:

- the declared hooks run: commands and analysis passes on demand, observers synchronously on
  analysis/lifecycle events, decoders in place of the built-in decoder for their own
  architecture ID, lifters for the instructions they claim;
- the host API in `mint/plugin/sdk.h` — bounded function enumeration, up to 64 KiB of mapped
  image memory per read, text queries for pseudo-C, IR, CFG, types, memory map and DWARF report,
  plugin output, and (only when the invocation carries the edit grant) annotations and type
  declarations through the same Program transaction a user edit uses.

What it does not buy:

- **No containment.** The code runs in Mint's own process. It can address any memory Mint can,
  it is reached by direct call with no IPC boundary, and a crash or a wild write takes the whole
  application with it. Recovery therefore names the libraries a killed process had loaded and
  never reloads them automatically (SDK-03).
- **No OS restriction.** The `allow_edits` switch limits the *host API*, not file, network or
  permission access. A plugin has exactly the app's permissions.
- **No persistence of the grant beyond the process.** A project names the libraries that were
  live; a new process starts with them unloaded.

The rights text is generated from the descriptor, not hand-written: every declared hook adds its
own line, the reachable surfaces (process memory, code, IPC) are always named, and a
decoder/lifter set changes the wording instead of keeping the command wording. `commandsText()`
carries the per-plugin record, so the text a user reads and the hooks actually published come
from the same descriptor. A hook set with an observer, pass, decoder or lifter also adds the
sentence that those hooks have no isolated equivalent.

**Revocation.** `PluginManager::unload(id)` removes the command/pass/observer registrations, the
permission record and the crash-record entry, and closes the library; the next load is untrusted
again. A published architecture decoder has no revocation point, because its callback is already
visible to the process-lifetime registry, so `unload` on such an ID returns `kUnsupported`
naming the pin instead of pretending. Built-in registrations supplied in-process are revocable the
same way as commands.

**Refusal is a no-op.** Path/size checks, ABI shape, duplicate IDs, duplicate commands, count
budgets, architecture-ID collisions, descriptor accessors that return null and hooks that throw
during registration all run before publication. A refusal closes the library, leaves command,
architecture, observer and preview maps untouched, and leaves **one** diagnostic naming the load
and the reason. The diagnostics ring is the only thing a refusal writes.

**Isolated command.** Android 10+ has a second mode: one command, a fresh analysis of the original
binary, a bounded plugin copy, a separate isolated UID process, exactly one Binder exchange. It is
not a "full sandbox for extensions":

- only *commands* exist there. Observers, analysis passes, decoders and lifters never run in the
  isolated process; they keep running in the trusted process under the contract above;
- the worker gets the original binary and the plugin copy as read-only descriptors, no project
  file, no patches, no annotations, and no edit grant;
- the caller's 60 s deadline bounds the *wait*. It is not a CPU or RAM quota, and a worker that
  outlives it is reported as a disconnect, not measured;
- the mode never falls back to trusted loading, so a command that needs a lifter or the type
  library fails visibly instead of silently running in-process.

Guaranteed inside that mode, because each one has a judgeable rule and a test rather than a wish:

- **The descriptor set is fixed at two.** One binary descriptor, one bounded plugin copy
  (16 MiB, regular, read-only, re-checked by the worker before a byte is read). The count is a
  declared protocol field, so a short body, a third descriptor or any appended field is refused
  before the files are touched. A bound instance is single-use, so a later call cannot be handed
  the previous call's descriptors.
- **Cancellation reaches both ends.** A cancelled call ends the caller's wait with one `cancelled`
  reason and unbinds, which destroys the single-use worker and kills its process; the next call
  reaches a fresh isolated PID.
- **Death is a reported failure, never a silence.** Worker exit, a dead binding, a null binding
  and a rejected handshake each end the call with their own reason; the next call connects again
  instead of reusing the corpse.
- **Every wait is bounded.** The deadline is armed before the bind, so it covers the bind, the
  handshake, the descriptor exchange and the result. The handshake runs on its own thread, because
  a blocking Binder call on the main thread would starve the handler that carries the deadline.
  The client accepts one response and the first terminal reason wins, so a late result cannot
  replace the timeout the user already saw.
- **The peer must be a different UID and a different PID** with the matching protocol version and
  no trailing bytes, so a platform that silently bound the service in-process is refused rather
  than read as isolation.

Explicitly **not** promised, so the mode is not read as a resource contract:

- no hard CPU limit and no hard RAM limit are enforced at any boundary. A worker that spins is
  stopped only when the user or the deadline retires it; nothing throttles it first, and the
  deadline does not measure it;
- the size caps are input caps, not allocation caps. After the two files are validated the worker
  may map up to the binary bound, and the plugin's own native code may allocate freely; a
  low-memory kill surfaces as the same reported death, not as a budget breach;
- termination is best effort through the process boundary. The platform destroys a bound-only
  isolated service, and a worker stuck where destruction cannot preempt it reports as a disconnect
  instead of being measured or force-reaped by Mint;
- the deadline bounds the wait, not the work. A worker that finishes after the deadline delivers
  into nothing and the result is lost; it is announced as a disconnect, never merged late.

**Where verification sits.** A plugin-produced decoder record, IR fragment, type declaration,
annotation edit, document type and edit revision pass the same validators the engine uses for its
own output, and every refusal names the broken contract in `pluginDiagnosticsText()`. Keeping that
verification equivalent to the native path, and keeping recovery from reloading trusted code, is
SDK-03. This section only asserts the boundary: nothing plugin-produced is published because the
plugin said so.

Regression suites: `app/hosttest/plugin_main.cpp` (`plugin_sdk`) and
`app/hosttest/architecture_sdk_main.cpp` (`architecture_sdk`). They drive the order a user meets
— refuse, load, unload, refuse again — plus a throwing hook of each kind, a duplicate trusted
load, an overlapping architecture ID, and the assertion that a longer hook set produces a longer
rights text. The isolated half is three layers: `SandboxCallTest` (JVM) owns the one-use, two-
descriptor, one-response, one-deadline rules and the armed-before-bind bound;
`SandboxProtocolParcelTest` (wire) owns the descriptor count and the read-only/regular re-check;
`NativePluginSandboxTest` (device) owns the real UID/PID, a real cancel, a real crash, a real
deadline and the fresh next call after each. All three layers passed: the JVM suite on the host and
both device suites on an API 33 arm64 emulator (see `quality/roadmap/evidence/SEC-05-isolated-ipc.md`).
A physical reference device, other vendor builds and the x86-64 host ABI are still outstanding, and
the J07 journey on a qualified artifact remains a release-phase item.


## Debugger target identity and address mapping

`DebuggerClient` keeps an explicit target generation: a counter incremented whenever the process identity, the connection or the target image changes. Establishing a mapping records the caller's image identity (the input digest in a Session) together with the image base and the runtime base, so the ASLR slide is `runtime base - image base` and is visible in the snapshot text.

- A process switch (RSP `T` stop with a different `p` PID, another `selectThread` process, DAP `process` event with a different `systemProcessId`), a target exit/exec (RSP `W`/`X`, DAP `exited`/`terminated`), a new connection and a protocol failure all archive the active mapping set and clear the exact register layout.
- A re-map, a successful attach or a new connection never resurrects an archived mapping. Archived addresses answer `ErrorCode::kNotFound` with a `stale` diagnostic naming the generation, the old process and the image; an address never mapped stays `kUnsupported`/`kUnmapped`. `addressMappingState` and the snapshot expose the counters.
- Only image-space addresses get this check, because they pass through the mapping: `memory-image`, `break-image`/`unbreak-image`, `pc-image`, stack annotation and `mapping`. Raw runtime commands (`memory`, `break`, `pc`) are reported but not translated, so a stale runtime address stays the caller's responsibility. That is an intentional limit, not a guessed fallback.
- DAP identity needs a numeric `systemProcessId` on the `process` event; a string or missing value leaves the current identity explicit but unchanged. RSP identity needs the server-reported numeric PID; without negotiated multiprocess support the single process identity is established by the first stop and invalidated by exit.
- A mapping configured before the target identity is known (before the first stop, or on a disconnected client) stays active until the first identity change; it is not invalidated by the stop that merely records the identity.

## Diagnostic export: field classification and opt-in contract

Scope: the support bundle written by
[`tools/mint_diagnostic.py`](../../tools/mint_diagnostic.py) and the "Export only the selected
content" row above. The reporter's process, channel and template are in
[bug-reports.md](bug-reports.md); this section is the part with a security claim in it.

The rule is **structural by default, consent per field**. A reported defect must be triageable
without the private input, so the default bundle describes the environment and nothing the user
wrote. Every field the tool can write falls into exactly one class below. The classes are fixed in
`FIELDS` in the tool, mirrored into `export-manifest.json` in every bundle, and asserted against
this document by `test_documentation_classifies_every_field`, so a field cannot be added to one
place only.

`always` is the structural minimum. `opt-in:<flag>` needs that flag; where the field has text, the
flag writes it to its own artifact so it can be dropped or handled separately. `never` means the
tool has no code path that copies it into a default artifact.

| Field | Class | Why |
| --- | --- | --- |
| `schema_version` | always | bundle format version |
| `generated_at` | always | UTC collection time |
| `tool` | always | the collector that wrote the bundle |
| `root_marker` | always | fixed marker name for the checkout |
| `revision.revision` | always | git HEAD; a 40 or 64 hex digest |
| `revision.branch` | always | branch name, not a path |
| `revision.dirty_files` | always | count of changed paths |
| `revision.dirty_sample` | opt-in:--dirty-sample | up to 20 changed path names, markers only |
| `app.version_name` | always | build version name |
| `app.version_code` | always | build version code |
| `app.application_id` | always | package id |
| `engine.sha256` | always | engine identity digest |
| `engine.recipe` | always | identity recipe text |
| `engine.inputs` | always | source glob list, repository relative |
| `engine.built` | always | identity compiled into a build tree |
| `engine.built_header` | always | generated header path, repository relative |
| `host.system` | always | OS family |
| `host.release` | always | kernel release |
| `host.machine` | always | CPU architecture |
| `host.python` | always | collector Python version |
| `host.cpu_count` | always | core count |
| `host.cwd` | always | working directory, markers only |
| `device.*` | opt-in:--device | typed KEY=VALUE facts the reporter supplied |
| `toolchains.*.version` | always | tool version banner |
| `toolchains.*.path` | always | whether the tool was found, never where |
| `input.name` | opt-in:--input | basename of the analysed file |
| `input.bytes` | opt-in:--input | input size |
| `input.sha256` | opt-in:--input | input digest |
| `input.container` | opt-in:--input | container label from 16 magic bytes |
| `settings` | opt-in:--settings | scalar settings values, redacted |
| `environment.*` | opt-in:--environment/--env | named variables, redacted |
| `log.kept_lines` | opt-in:--log | window length |
| `log.dropped_lines` | opt-in:--log | lines cut by the window |
| `log.total_lines` | opt-in:--log | lines the source log had |
| `log.kept_bytes` | opt-in:--log | window size after the byte cap |
| `log.dropped_bytes` | opt-in:--log | bytes cut by the byte cap |
| `log.redactions` | opt-in:--log | redaction counts by kind |
| `log_text` | opt-in:--log | window text in `log-window.txt` |
| `notes.file` | opt-in:--notes | notes file basename |
| `notes.kept_bytes` | opt-in:--notes | kept note size after the cap |
| `notes.dropped_bytes` | opt-in:--notes | note text cut by the cap |
| `notes.redactions` | opt-in:--notes | redaction counts in the note |
| `notes_text` | opt-in:--notes | note text in `notes.md` |
| `redaction_rules` | always | applied rules, written in markers |
| `never_included` | always | the promise list repeated for the reader |

Never, in any configuration of the current tool:

| Never | Why a separate request exists |
| --- | --- |
| input bytes | the digest identifies the file; a copy is asked for per item |
| project / Program / cache files | structure only, never the analysed project |
| annotations and comments in the Program | they can quote the customer's binary |
| raw absolute paths | reduced to `<repo>`, `<home>`, `<tmp>` or `<abs>/<basename>` |
| environment dump | only named variables, and only when asked |
| credentials and tokens | replaced by `<token>` when a rule recognises the shape |

### The opt-in contract

- One flag, one field group, one artifact. `--notes` writes `notes.md`, `--log` writes
  `log-window.txt`; neither is created when its flag is absent, and `bundle.json` records the group
  as `null` instead of an empty shell that suggests it was collected.
- `--environment` takes the documented allowlist and `--env NAME` takes exactly one named variable,
  so a reporter can hand over `ANDROID_SERIAL` without handing over `CC`. Neither is read by default.
- The consent is visible twice: `collect --help` states per flag what leaves the machine
  (`opt-in:` prefix), and `bundle.md` repeats the given flags under *What was opted in* while the
  absent ones stay titled `(not asked for: …)`. `export-manifest.json` carries the same map as
  data, with `given` per flag.
- Paths never survive raw. Inside the checkout, home and temp they become `<repo>`, `<home>`,
  `<tmp>`; any other absolute path keeps its last component as `<abs>/x.so`. A deep
  `/Users/<name>/clients/<nda>/x.so` therefore reduces to `<abs>/x.so` in every artifact, and the
  rule list itself is written in markers so the home path is not published by the redaction log.
- Redaction is textual and is a floor, not a guarantee: a bespoke licence key or a bare host name
  without a path survives. The reporter is told to skim `bundle.md` before sending, and the
  classification above is the promise; the redactor is the best effort on top.

### Bounded logs

A bounded window is pointless if the log behind it is unbounded, so the size is bounded twice:

- the window is capped by `--window` lines **and** `--max-bytes` bytes (default 65 536). The newest
  bytes are kept on a line boundary; the count of dropped bytes is recorded and printed in
  `bundle.md` like dropped lines;
- `mint_diagnostic.py trim --log FILE --cap BYTES` caps a local log file in place: the oldest whole
  lines go, a `[mint_diagnostic] trimmed …` marker line records how much, and the replacement is
  written through a temporary name so an interrupted trim leaves the old file intact. `--cap`
  defaults to the same 65 536. The cap bounds the kept log content; the marker line is added on top
  (about 60 bytes), and the command prints the final size.

Both limits are driven past in `tools/tests/test_mint_diagnostic.py`
(`test_log_window_respects_the_byte_cap`, `test_trim_caps_a_local_log_and_keeps_the_newest`), which
assert the resulting size and that the newest lines survive. The Android Log pane is bounded too
(`LogRing`, 64 KiB, oldest whole lines dropped and counted) but the app writes no log file, so on a
device a log exists only as the pane text a reporter copies out; the file bounds above then apply to
that copy. See the limits in [bug-reports.md](bug-reports.md#9-limits).

`trim` bounds size only. It does not redact: a trimmed log is still a local file, and redaction runs
when a bundle is collected from it.

### Verification

```sh
python3 -m unittest tools.tests.test_mint_diagnostic
```

The suite holds a default export to a scan with no absolute path, no credential shape and none of
the input's bytes (`assert_structural`), then repeats the scan with every opt-in on and a deep
private path in the log, notes and settings. Removing a redaction rule, an allowlist entry or a cap
turns at least one assertion red. `quality/roadmap/evidence/SEC-07-diagnostic-export.md` keeps the
commands and the mutation checks.
