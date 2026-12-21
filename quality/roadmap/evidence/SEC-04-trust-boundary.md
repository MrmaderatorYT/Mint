# SEC-04 — trusted native extensions vs. isolated commands

Task: roadmap section 10, `SEC-04 / P0`. Owner `roadmap_b_sec_04`. Tree: `build/sec04`.
No device run: everything below is the host surface (scope rule — local engine, repository fixtures).

## The contract this change enforces

Loading a native library is a decision **per call**, not a property of the file, the project or the
previous process.

| Step | API | What happens | What is registered |
| --- | --- | --- | --- |
| refuse | `load(path, false)` | path/size/ABI validation, descriptor read, rights text generated, library closed | nothing — not a command, not a pass, not an observer, not a decoder, not a crash-record line |
| grant | `load(path, true)` | same validation, then publication | the declared hooks, plus the same generated rights record |
| revoke | `unload(id)` | registrations erased first, then `dlclose`, crash-record line dropped | nothing; the next load is untrusted again |

Running a previewed id is refused with *"plugin command is previewed only; load it with explicit
native trust"* (`ErrorCode::kUnsupported`), not *"unknown plugin command"*, so the missing step is
named. `unload` and `load` are wired through `Session`, JNI (`plugin-unload`), the plugin menu and the
headless `plugin-unload` op.

### What explicit trust buys

- the declared hooks run: commands and analysis passes on demand, observers synchronously on
  lifecycle events, a decoder in place of the built-in decoder **for its own architecture ID**, a
  lifter for the instructions it claims;
- the host API in `mint/plugin/sdk.h`: bounded function enumeration, ≤64 KiB of mapped image memory
  per read, text queries for pseudo-C/IR/CFG/types/memory map/DWARF, plugin output, and — only when
  the invocation carries the edit grant — annotations and type declarations through the same Program
  transaction a user edit uses, with the same validation and undo.

### What it does not buy

- **No containment.** The code runs in Mint's own process, is reached by direct call, can address any
  memory Mint can, and a crash or wild write takes the application with it. Recovery therefore names
  the libraries a killed process had loaded and never reloads them (SDK-03).
- **No OS restriction.** The edit switch limits the host API, not file/network/permission access.
- **No cross-process persistence of the grant.** A project names what was live; a new process starts
  with it unloaded.
- **Not a sandbox.** The runtime says so per plugin (`plugin_runtime.cpp:226`, `:429`).

### Why isolated mode is commands-only

The isolated command mode is a different mechanism with a different rights set: one command, fresh
analysis of the original binary, a bounded plugin copy, a separate isolated UID process, one Binder
exchange, no project state, no edit grant, 60 s caller deadline. It is **not** containment of SDK
hooks: `observers`, `analysis passes`, `decoders` and `lifters` have no isolated equivalent and always
run in the trusted process. When a plugin declares any of them the generated text adds that sentence
(`plugin_runtime.cpp:225-226`), and the mode never falls back to trusted loading.

### Rights text is generated, not written

`Impl::permissionText` (`plugin_runtime.cpp:210-230`) builds the text from the descriptor's hook set:
one line per declared hook, plus fixed lines naming process memory, code, host data, edits, events,
IPC and isolation. More hooks ⇒ more lines; a decoder/lifter set also changes the `code:` wording.
The `hooks:` line therefore cannot be smaller than the code being granted.

## Reconciliation: matrix and security model

The support matrix had no extension surface at all, and the runtime said only *"not sandboxed"*
while the isolated mode read like containment of everything. Both now say the same thing in the same
words:

- `docs/production/support-matrix.json:349` (`native_listing.limits`) and `:371`
  (`native_lift.limits`) — *"a plugin is in-process native code, not a sandbox, and architecture hooks
  have no isolated command mode"*; `docs/production/security-model.md` added to `sources`.
- `docs/production/security-model.md:10` — table row rewritten: *"Android isolated commands are a
  separate UID process over Binder for one command on the original binary and a plugin copy; that mode
  covers commands only"*.
- `docs/production/security-model.md:131` — *"It is not a 'full sandbox for extensions'"* with the
  four bullets (`:133-141`, each naming a non-promise: commands-only, no project state or edit grant,
  deadline ≠ quota, no trusted fallback).
- `docs/production/support-matrix.md:22-25` — a decoder plugin never upgrades a cell; the trust
  contract lives in the security model.
- `app/src/main/cpp/mint/plugin/plugin_runtime.cpp:429` — *"not a sandbox"*, and the isolated line
  says *"one command"*, the deadline is not a quota and there is no fallback.
- `docs/production/acceptance-journeys.md:46`, `README.md:350,354,638`,
  `docs/user/headless-and-sdk.md:166-172` — same wording.

No remaining claim in the matrix, the doc or the runtime presents isolated mode as a sandbox for SDK
hooks.

## Changed files

| File | Change |
| --- | --- |
| `app/src/main/cpp/mint/plugin/plugin_runtime.h` | preview/grant contract, `unload`, trust view doc |
| `app/src/main/cpp/mint/plugin/plugin_runtime.cpp` | preview path publishing nothing, hook-derived rights text, `unload` with deregister-then-close, one `load:` diagnostic per refusal, exception text per hook |
| `app/src/main/cpp/mint/plugin/architecture_bridge.h` | `validateArchitecturePlugin` |
| `app/src/main/cpp/mint/plugin/architecture_bridge.cpp` | `publish` flag (dry run), ABI2 table check extracted and shared by preview and registration |
| `app/src/main/cpp/mint/session.h` | `unloadPlugin(id)` |
| `app/src/main/cpp/jni/mint_session_jni.cpp` | `plugin-unload` |
| `app/src/main/java/com/ccs/mint/core/MintSession.java` | `unloadPlugin` |
| `app/src/main/java/com/ccs/mint/ui/WorkspaceActivity.java` | unload menu entry, "commands and permissions" |
| `app/src/main/res/values/workspace_strings.xml`, `values-uk/…` | trust details (buys / does not buy), isolated explanation (commands only, no edit grant, deadline ≠ quota), unload strings |
| `app/hosttest/plugin_main.cpp` | `trustBoundary` suite, throwing command/pass/observer fixtures |
| `app/hosttest/architecture_sdk_main.cpp` | untrusted decoder preview publishes nothing, decoder wording, overlapping-ID refusal, pinned-unload refusal |
| `app/hosttest/headless_main.cpp` | `plugin-unload` op + usage text |
| `docs/production/security-model.md` | row rewrite, new "Trusted native extensions and isolated commands" section, SDK-03 boundary |
| `docs/production/support-matrix.json` | trust sentences on `native_listing`/`native_lift`, security model as source |
| `docs/production/support-matrix.md`, `acceptance-journeys.md`, `README.md`, `docs/user/headless-and-sdk.md` | reconciled wording |

## Tests

Both suites extend the existing SDK harnesses — no parallel harness, no snapshot of pseudo-C.

`app/hosttest/plugin_main.cpp` (SEMANTICS of trust) drives the order a user meets: refuse → load →
unload → refuse again. It asserts the preview registers nothing (a `\t`-free view, run refused with
the *previewed only* message), that the generated text names memory/code/ipc and *"not a sandbox"*,
that a hook set with a pass and an observer yields a **longer** permission block than a single
command and adds the *"no isolated command mode at all"* sentence, that a duplicate trusted load is
refused without stealing the first record, that unload removes command + record + callability while a
refused unload says *unknown*, that a forgotten preview leaves the view tab-free again, and that a
throwing command/observer/pass each produce exactly one diagnostic with the native message and no
deregistration.

`app/hosttest/architecture_sdk_main.cpp` (decoders) asserts an untrusted decoder load publishes
nothing and keeps `architectureDescriptions()` constant, that the preview uses decoder wording, that
an overlap with a published architecture ID is refused with the collision named and the registry
unchanged, and that `unload` on a published decoder is refused as `pinned` while the callback stays
callable.

### Suites

```
$ ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir build/sec04 \
    -R 'plugin_sdk|architecture_sdk|security_open_contract|platform_extensions|production_support_matrix|support_matrix_mirror' \
    --output-on-failure
Test project /Users/dmytoparkhomenko/Documents/CyberCraftStudio/Mint/build/sec04
    Start  1: production_support_matrix
1/6 Test  #1: production_support_matrix ........   Passed    0.17 sec
    Start 20: plugin_sdk
2/6 Test #20: plugin_sdk .......................   Passed    0.38 sec
    Start 21: architecture_sdk
3/6 Test #21: architecture_sdk .................   Passed    0.15 sec
    Start 31: platform_extensions
4/6 Test #31: platform_extensions ..............   Passed    0.21 sec
    Start 58: security_open_contract
5/6 Test #58: security_open_contract ...........   Passed    0.12 sec
    Start 63: support_matrix_mirror
6/6 Test #63: support_matrix_mirror ............   Passed    0.21 sec

100% tests passed out of 6
```

`security_open_contract` is the regression that opening a binary still reveals no `\t` command and no
`arch=` line, i.e. the new trust view did not leak into the open path.

Headless build and DSL after the `plugin-unload` edit:

```
$ cmake --build build/sec04 --target mint_headless -j8
[100%] Built target mint_headless
$ ctest --test-dir build/sec04 -R '^headless_(summary|script|batch)$' --output-on-failure
1/3 Test  #3: headless_batch ...................   Passed   22.12 sec
2/3 Test #60: headless_summary .................   Passed    0.21 sec
3/3 Test #62: headless_script ..................   Passed    1.29 sec

100% tests passed out of 3
```

End-to-end through the shipped CLI (`--script`, one command per line):

```
$ mint_headless /tmp/sec04-input.bin --project /tmp/sec04-proj.mint --raw x86-64 0x8000000000001000 0x8000000000001000 \
    --plugin build/sec04/libmint_sample_plugin.so --trust-native --script /tmp/sec04.dsl
   # dsl: plugin-run sample/inventory / plugin-unload sample / plugins / plugin-run sample/inventory
sample inventory: 1 functions
0x8000000000001000	_start
…(plugins: only the two mode headers, no `sample/inventory`, no `plugin sample (…)` block)…
mint_headless: script line 4: not-found: unknown plugin command       # exit 1
```

Preview path through the same CLI:

```
$ mint_headless … --plugin build/sec04/libmint_sample_plugin.so plugins
preview sample - not trusted, nothing registered: …/libmint_sample_plugin.so
  previewed sample/inventory	(load with trust to call it)
plugin sample (Mint SDK sample)
  hooks: 1 command
…
  isolation: none; trusted mode is not a sandbox, and only a command can be re-run in the isolated command mode, under a different rights set
$ mint_headless … --plugin … plugin-run sample/inventory
mint_headless: unsupported: plugin command is previewed only; load it with explicit native trust
```

Matrix and ledger:

```
$ python3 tools/mint_verify_support_matrix.py
Support matrix: 48 target tuples, 528 operation cells
$ python3 -m unittest tools.tests.test_mint_verify_support_matrix   # 4 tests, OK
$ python3 tools/mint_roadmap.py verify
ledger: 118 tasks, 10 hard gates, ok
$ python3 -m unittest tools.tests.test_mint_roadmap                 # 38 tests, OK
```

## Mutation checks

Each mutation was applied to the source, the two suites rebuilt, the run recorded, then the file
restored and the suites re-run green.

| # | Mutation | Observed | Survives? |
| --- | --- | --- | --- |
| 1 | `run()` no longer consults previewed ids | `FAIL SDK: the refusal names the missing trust step instead of 'unknown command'` | no |
| 2 | `permissionText` returns a constant block | `FAIL SDK: the hook count comes from the descriptor`, `every declared hook is named`, `the observer reach has its own line`, `text says a non-command hook has no isolated equivalent`; `FAIL architecture SDK: a decoder hook changes the explanation…` | no |
| 3 | untrusted load publishes (`if(false)` over `if(!trustNativeCode)`) | `FAIL SDK: the preview names the plugin and its state`, `a previewed command is not callable`, `the refusal names the missing trust step`, `the held preview survived the refusal`, `the same path loads once trust is explicit`, `after unload the plugin is untrusted again`; `FAIL architecture SDK: the preview names the decoder and its state` | no |
| 4 | `unload` keeps the command/pass registrations and still `dlclose`s | `AddressSanitizer: SEGV (<unknown module>)`, exit 134 — the calls land in a closed DSO | no (abort) |
| 5 | `unload` skips erasing the plugin ID (`plugins.erase` dropped) | `FAIL SDK: unloading an absent plugin is refused`, `the refused unload says why`, `after unload the plugin is untrusted again`, and the later trusted load fails as a duplicate | no |
| 6 | architecture collision check removed from the registry | `FAIL architecture SDK: validation refuses a second plugin for a taken architecture ID` | no |

Mutation 4 is the ordering proof: deregistering before `dlclose` is what keeps a callable-through
command or a decoding registry from pointing at unloaded code.

## Limits

- **A trusted plugin runs in-process with the full engine.** No address-space or permission split, no
  IPC, no timeout, no memory cap. Only the host API contract and the `allow_edits` switch constrain
  it; anything the engine does not intercept is the plugin's to abuse.
- **Revocation is partial by construction.** A published decoder/lifter callback is visible to the
  process-lifetime registry, so `unload` returns `kUnsupported` naming the pin and the DSO stays
  loaded until exit. Only command, pass and observer plugins become fully revocable.
- **The grant is not persisted.** Reopening a project never restores trust; that is SDK-03's recovery
  path, and this change only keeps the crash record faithful (a revoked path stops being recorded).
- **Architecture collision detection is per process.** Two `PluginManager`s in one process share the
  registry, so an ID taken elsewhere is refused here as well; nothing spans processes.
- **Device half unverified in this run.** UID/PID separation, descriptor denial, worker death and the
  deadline remain `NativePluginSandboxTest` + J07 on a device; only the host build was exercised. The
  trust/preview/unload flow has no Android instrumentation yet.
- **SDK-03 owns artifact verification.** This change asserts the boundary — plugin decodes, IR
  fragments, type declarations, edits and revisions pass the engine's own validators, refusals land in
  `pluginDiagnosticsText()`, nothing is published because the plugin said so — but proving that
  verification is *equivalent* to the native path, and keeping recovery from reloading trusted code,
  is SEC/SDK-03 (`app/hosttest/architecture_sdk_main.cpp` rejection cases, `verifiedTypes` in
  `app/hosttest/plugin_main.cpp` are the existing evidence it builds on).
- **`loadPluginDescriptor` always passes trust**, because it only runs in an isolated worker or on an
  explicitly trusted path; a preview over a borrowed FD is not exposed.
