# DYN-02 · explicit address mapping/ASLR and process/image identity

- Task: DYN-02 (P0, roadmap §11 TOOLS), owner `roadmap_b_dyn_02`.
- Verdict: implementation + tests green on the recorded revision. No close performed by the worker.
- Scope: `app/src/main/cpp/mint/debug/debugger.{h,cpp}`, `app/src/main/cpp/mint/power_session.cpp`, the two
  existing debugger suites, `docs/production/security-model.md`, `docs/production/support-matrix.json`.
  `debug_session.cpp` and `external_debug_session.cpp` were read, not modified.

## State model

`DebuggerClient` owns a `targetGeneration` counter and an `identityEstablished` flag. A mapping records
the caller's image identity (input digest from `Session`), the image base and the runtime base; the ASLR
slide is `runtime base - image base` and is printed in the snapshot text. `dropIdentity(reason)` moves
the active set into a bounded (64-entry) stale archive, clears the exact register layout and advances the
generation. `addressMappingState`/`runtimeMappingState` and the snapshot counters expose the state.

## Scenarios and assertions

| Roadmap requirement | Stream | Assertions |
| --- | --- | --- |
| ASLR base change moves reported addresses | RSP `T05thread:p1.2`, two `setImageMappings` at `0x7000000` then `0x9000000` | `imageToRuntime(0x1010)` returns `0x7000010` then `0x9000010`; old runtime address becomes `kStale` |
| Stale address is reported stale, not resolved | same stream, after re-map | `runtimeToImage(0x7000010)` → `kNotFound`, message contains `stale` and `generation`; `imageToRuntime(0x9000010)` still resolves |
| Switch process drops mappings and layout | `selectThread(2,2)` with an identical TID in another PIDs | generation advances, `activeMappings==0`, `imageId` empty, `kStale` for the old address, message names `process 0x1`, register read falls back to the raw register file (`registerLayoutEntries==0`) |
| Same TID in a different process is a different process | `p1.2` → `p2.2` | switch is driven by the PID, not the TID; switching back is a second change and does not resurrect the mapping |
| Exec resets register layout | single-process `g` read, then `W00` exit | `registerLayoutEntries` 1 → 0, identity dropped, mapping archived; no operation reuses the pre-exec mapping |
| Reconnect does not resurrect pre-disconnect mappings | `disconnect()`, then `connect()` to a new stream with the same TID | stale counter kept, `activeMappings==0`, address stays `kStale`, read registers returns the raw file, explicit re-map resolves at the new base |
| DAP identity | `process` event with `systemProcessId` 456, then `exited`, then reattach | process event stales the mapping and names `process 0x7b`; exit drops the identity; reattach does not resurrect; snapshot text reports `not established` and `0 active, 2 stale` |
| Never mapped vs stale | any stream | never-mapped address is `kUnmapped`/`kUnsupported`, not stale |

Assertions also cover the snapshot text and counters, so the mapping state is checked directly and not
only through command success.

## Commands that now return staleness

Image-space addresses, because they pass through the mapping:

- `memory-image` — `imageToRuntime` for the first and last byte; a stale or cross-mapping range fails.
- `break-image`, `unbreak-image` — `imageToRuntime` before `setBreakpoint`.
- `pc-image` — `runtimeToImage` of the current PC.
- `mapping` — new read-only probe that prints `active`/`stale`/`unmapped`.
- `stack` — per-frame annotation prints `stale` instead of `unmapped`.

## Explicit limit

Raw runtime commands (`memory`, `break`, `pc`) are reported but not translated by the ASLR slide, so a
stale runtime address stays the caller's responsibility. They answer with target data or an unmapped
diagnostic exactly as before this task. `memory`, `break`, `pc` therefore did not change.

## Verification

| Command | Result |
| --- | --- |
| `cmake --build build/hosttest --target mint_debugger_test mint_debugger_portability_tests mint_platform_extensions_test --parallel 4` | exit 0 (`build.log`) |
| `./build/hosttest/mint_debugger_portability_tests` | 170 checks passed (`debugger_portability.log`) |
| `./build/hosttest/mint_debugger_test` | 20777 checks passed (`debugger_protocols.log`) |
| `ctest --test-dir build/hosttest -R "debugger|external_debug|platform_extensions|headless" --output-on-failure` | 8/8 passed: headless_batch, debugger_protocols, platform_extensions, external_debug, debugger_portability, external_debug_integration, headless_summary, headless_script (`ctest.log`) |
| `python3 tools/mint_roadmap.py verify` | `ledger: 118 tasks, 10 hard gates, ok` |

## Limits and follow-ups

- RSP has no exec notification; exec is modelled as exit followed by a new stop or connection, so a
  same-connection restart requires an explicit re-map. DAP identity needs a numeric `systemProcessId`.
- Only the 64 most recent archived mapping entries are kept for the stale diagnostic; older ones degrade
  to `kUnsupported`.
- Single-process RSP identity comes from the first stop, so an exec without exit is not detectable.
- No real GDB/LLDB server was exercised here (DYN-03 owns that); all streams are recorded fixtures.
- A mapping configured before the target identity is known stays active until the first identity change.
