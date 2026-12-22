# SDK-03 evidence — plugin-produced IR/types/targets verification and crash recovery

Task: SDK-03 (P0, roadmap §11). Owner `roadmap_b_sdk_03`. Definition of Done: roadmap §15.

## 1. Obligation A — plugin output goes through the host's own verification

A trusted native plugin cannot hand the host an unchecked fact. Every fact a plugin
produces is either the engine's own path (types, annotations, program edits) or is
re-verified by the host before it becomes a model fact. Nothing a plugin returns is
trusted because the plugin is trusted.

| Fact | Host verification |
| --- | --- |
| Program edit (`host->edit`) | `Session::editAnnotation`: the same validated Program transaction, undo entry and rollback a user edit gets (mapped/executable/patch-overlap/prototype checks). |
| Type (`host->define_type`) | `Session::defineType`: same declaration parser, `references()` check, layout resolver, cycle/width budget and atomic type-library transaction as the user `type` command. |
| Decoded instruction | `architecture_bridge::adapt`: exact address, POD size, size range, view bound, flow kind, mnemonic/operand text, target contract (see below), 64-bit address wrap; failures publish no partial record. |
| Lifted IR fragment | the fragment is built into a scratch `IrFunction` and must pass `IrFunction::verify()` (widths, temp range, constant fit, opcode arity, per-op width rules) before a single op is merged; on failure the whole fragment is replaced by one explicit intrinsic. |
| Lifecycle/command status | non-zero return, host `fatal` or non-empty `last_error` all fail the invocation. |

No unverified block, out-of-range operand, impossible width or unknown target reaches
the Program.

### Target contract (new)

A target is a model fact. Previously only "flow kind says direct" had to agree with
"target is present". Now also: the target has to be an address the architecture can
start an instruction at. `MINT_ARCHITECTURE_NO_TARGET` is `UINT64_MAX`, so a target
above the address space is already impossible; the added rule is alignment:

* direct (`JUMP`/`CONDITIONAL_JUMP`/`CALL`) with no target → refused;
* non-direct flow that claims a target → refused;
* target not a multiple of `instruction_alignment` (when the decoder declares one
  above 1) → refused.

### Rejection diagnostics

A native plugin has no debugger and no return channel wider than `int`. Each refusal
is recorded (`plugin/plugin_diagnostics.{h,cpp}`: 32 entries, 192-byte reasons,
thread-safe, oldest evicted, total counted) and surfaced through
`Session::pluginDiagnosticsText()`, `PluginManager::diagnosticsText()` and the
headless `plugin-diagnostics` command, as `area: reason`.

Reasons covered by tests (`app/hosttest/architecture_sdk_main.cpp`):

* decode: `direct flow carries no target`, `non-direct flow claims a target`,
  `target violates the declared alignment`;
* lift/IR: `operand width is not 1/2/4/8/16`, `temp index is out of range`,
  `unknown opcode`, `fragment has more than 64 operations`,
  `block 0 has a return before its last instruction`,
  `block 0 has a branch before its last instruction`, `missing destination`,
  `temp is read before it is defined`;
* type (`app/hosttest/plugin_main.cpp`): `unknown type 'uint24_t'` and
  `enum value does not fit its integer base`, both after the valid declaration in
  the same invocation was committed.

Further refusals implemented but not each individually asserted: size outside the
declared range, size beyond the borrowed view, changed struct/address, nonzero
reserved bytes, unterminated/control-byte text, instruction crossing the top of the
address space, register slice outside the register file, non-pointer-width control
destination, temp used at two widths, fragment/dispatch control mismatch, temp-space
overflow.

Positive cases: the accepted type is a compiled definition that renders a C header;
a valid aligned target survives with its exact 64-bit value; a good fragment leaves
zero diagnostics; valid edits still take the ordinary undo transaction.

## 2. Obligation B — recovery after a plugin killed the process

Bridge is **process-local** (`dlopen` with `RTLD_LOCAL`; decoder registry is a
process-wide static). There is no supervisor process, so "recovery" is what the next
process does on the same project.

Record: `<project>.plugins`, `MINTPLG 1` header, a state word (`live` / `skipped` /
`clean`) and one absolute path per library. Written through `mkstemp` + `fsync` +
`rename` when a library is loaded; marked clean from the `Session` destructor; an
explicit `load()` removes its own path and clears the skip. State `live` means the
owner never exited, so the next open reports it once, then stores `skipped` so the
death is not re-claimed. A `clean` record lists paths but reports nothing.

Recovery never auto-loads. `bindProject` (from `attachProject`) reads the record and
`pluginRecoveryText()` states the death and the skipped library with the opt-in
command; it is printed at the head of `plugins`, and the headless `plugin-recovery`
command exists for it.

Tested with a real death: child process loads the plugin, commits a Program edit and
leaves through `std::_Exit` (no destructors). Parent then asserts the record survived,
reopens the project, and that: the crashed process's edit survived, the plugin is not
loaded, the notice names the library and the opt-in, an explicit load restores the
command and clears the skip, a later session reports nothing. The negative pair opens
the same project in a session that loads the plugin and exits normally first: no
notice, and the plugin is still not auto-loaded.

`fork()` + `_Exit` work under ASan/UBSan here; the child inherits the parent's
already-established sanitizer runtime and is checked by the parent's assertions.

## 3. Fixture vs clamp decision (why the target/size checks are not loosened)

Observation: `sample_architecture.c` reports `size = 9` for its `0x10` branch while
`dynamicLifetime` hands it a 1-byte view (`ByteView(bytes + 1, 1)`) for the `0xFF`
`ret` instruction. Registration failed and looked like a regression.

Decision: the fixture is correct, the check is correct, and the *invocation* of the
suite was wrong — a relative library path. Evidence, in order:

1. The reported status was `plugin requires an explicit absolute library path`
   (`build/sdk03` run from the repository root). The ctest registration
   (`add_test(NAME architecture_sdk COMMAND mint_architecture_sdk_test
   $<TARGET_FILE:...>)`) always passes absolute paths. Re-running with `$PWD/...`
   made the suite pass with 122 checks and no code change.
2. The size/view question stands on its own: `Disassembler::decodePlugin`
   (`app/src/main/cpp/mint/disasm/disassembler.cpp:214-218`) already rejects
   `decoded.record.size > code.size()` *independently* of `adapt`. `adapt` runs
   first, so clamping there and not in `decodePlugin` would only move the drop one
   level later. The view is the bytes the decoder was actually given; a decoder
   cannot have inspected bytes it never received, so a size beyond the view is an
   objectively wrong answer, not a caller preference. A `ret` reporting 9 bytes
   would be wrong even though the neighbouring instruction is 9 bytes.
3. Where the mapping ends, the caller slices the view by `maxInstructionSize()`;
   the end-of-mapping case is exactly the one that must be refused rather than
   guessed.

Therefore: no clamp, and the target contract added here was not loosened.

## 4. Commands and results

Build (out-of-tree to avoid the busy shared `build/hosttest`):

```
cmake -S app/hosttest -B build/sdk03 -DCMAKE_BUILD_TYPE=Debug
cmake --build build/sdk03 --target mint_plugin_test mint_architecture_sdk_test \
      mint_program_recovery_test mint_security_open_test mint_headless -j8      # exit 0
./build/sdk03/mint_architecture_sdk_test $PWD/build/sdk03/libmint_sample_architecture.so \
      $PWD/build/sdk03/libmint_sample_plugin.so $PWD/build/sdk03/libmint_sample_semantics.so
      -> Architecture C SDK: 122 checks; passed                                (log: architecture_sdk.log)
./build/sdk03/mint_plugin_test $PWD/build/sdk03/libmint_sample_plugin.so \
      $PWD/build/sdk03/libmint_sample_extension.so
      -> Plugin SDK: 54 checks, passed                                          (log: plugin_sdk.log)
./build/sdk03/mint_program_recovery_test -> status 0                            (log: program_recovery.log)
ctest --test-dir build/sdk03 -R '^(plugin_sdk|architecture_sdk|security_open_contract|headless_script|headless_summary|program_recovery)$'
      -> 100% tests passed out of 6                                             (log: ctest-subsystem.log)
```

`mint_program_recovery_test`, `security_open_contract`, `headless_script`,
`headless_summary` are the neighbouring suites and pass in the same run.

### Sanitizer alarms seen on the way — both stale-object layout, not product defects

Mid-task both plugin suites and `program_recovery` aborted inside libc++
(`vector::__base_destruct_at_end` / null-pointer offset, and an ASan
`stack-buffer-overflow` "just past `Session`") in `Session::beginOpen()`. The tree is
shared and another task added `Session::interrupted_` (session.h) while earlier objects
in the build directory had been compiled against the previous layout — a mismatch of
size, not of behaviour. A clean rebuild of the two targets (`--clean-first`) fixed all
three suites with no code change, and `program_recovery` then passed. Anything built
before that rebuild and not rebuilt is the suspect, not the change under review.

Also, `program_session.cpp` needed a one-character-class syntax fix while building —
`testing::projectIoHooks().write:::write` lexes as `write::` `:` and the file does not
compile as written; changed to `? ... : ::write` (same tokens, three lines, no behaviour
change).

## 5. Sidecar facts and limits

* The record is a sibling of the project (`<project>.plugins`), like the `.analysis`
  cache. It only appears once a plugin was loaded for that project; with no plugins
  the file is removed, so ordinary projects gain no file.
* Every record write is best effort by design: unwritable directory, `fsync` or
  `rename` failure only loses the notice, it never blocks `attachProject` or the
  analysis. A malformed record is treated as absent.
* The record lists absolute paths only; relative or oversized entries are ignored on
  read. A library that no longer exists stays listed until the user resolves it.
* **Architecture decoders are process-global and pinned**: after a same-process
  "crash" they remain registered, so only *command* plugins are provably not loaded
  after recovery. The test therefore uses a command plugin for the recovery proof.
  A genuine process restart is simulated with `fork()` + `std::_Exit`, not observed
  by a supervisor.
* The record does not hash or verify the library; identity is the path. Replacing
  the file at the same path re-uses the entry.
* The sidecar is written `mkstemp` → `fsync` → `rename`; a failure at any of those
  steps only loses the notice. Nothing about opening a project depends on it.

## 6. Final confirmation on the latest tree

Re-ran an incremental build plus both suites after the last concurrent edits landed:
`build=0`, `Plugin SDK: 54 checks, passed` (status 0), `Architecture C SDK: 122 checks;
passed` (status 0). The `status=0`/`ctest_status=0` lines in the log files are the exit
codes of the commands named in §4.

Unfinished: nothing in SDK-03 itself. Not run here: Android/JNI paths (descriptor-based
`android_dlopen_ext` loading is compiled but not exercised on a device), and the
marketplace/binding scope explicitly outside 1.0.


## Lead review and current-tree rerun · 2026-12-22

Lead review found no defect; no code changed. No path loads a plugin automatically on reopen; on Android,
plugins are loaded by explicit request inside `SandboxPluginService`.
Rerun: Plugin SDK 98 checks, Architecture C SDK 138 checks; all pass. Not exercised on an Android device.

Full host ctest on this tree (ASan+UBSan): 115/117. The two failures, `production_upstream_elf64_{aarch64,x86_64}`,
need the unfetched upstream corpus manifest and failed identically before these edits.
Per-test list: `quality/roadmap/evidence/FMT-05/ctest-2026-12-22.log`. JNI suite: 270 checks, 0 failures.
