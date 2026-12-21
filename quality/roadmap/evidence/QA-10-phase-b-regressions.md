# QA-10 · Phase B regressions

The original [cold-run audit](phase-b-audit-2026-12-16.md) explained the
missing prerequisites and captured the two reproducible stale-analysis
failures. The cold `mint_state_tests` target now builds `mint_headless` and the
debug-loader corpus, and the PR driver includes Lua, the host process-death
test and a command-level invalidation check.

| Failure or coverage gap | Why earlier checks missed it | Regression in the merge or targeted gate |
| --- | --- | --- |
| `program_recovery` and `program_migration_debug` lacked inputs in a clean build | A broader or reused build already contained the executable and sidecar fixtures. | `mint_state_tests` owns both dependencies. The first build from an empty directory passed both tests. |
| x86 AL shift by eight returned the old value | The narrow-width IR expectation matched the generic shift implementation. | The ELF64 x86-64 test compares Pseudo-C to an independent instruction-semantics implementation for 3,420 narrow shifts and 570 conditional branches. |
| Callee edits left caller memory findings and field offsets stale | Local cache tests used the edited function's entry. | The repeated memory and type tests compare caller facts against a cacheless analysis after patch, undo, redo and reopen. The invalidation suite includes entry and interior addresses and mixed code/data edits. |
| Fallback reports omitted analysis stage or follow-up action | The previous headless test checked the partial status with generic metadata. | The CFG fixture asserts status, reason, address, `analysis=cfg` and `action=inspect-cfg`. The AST and type suites cover the other causes. |
| Lua cancellation was tested before execution only | No runtime-hook or UI token path was exercised. An Android build also retained an older Lua runtime object alongside the new JNI caller. | The host test cancels on the eighth active runtime poll. The Android JVM and UI probes exercise a cancelled edit grant, and UI checks the report and prior Program state. The rebuilt Android object and the APK library hash were checked before the repeat. |
| A plugin probe matched obsolete UI wording | A single assertion mixed the registry content and trust-boundary description. | The JVM probe verifies registry equality separately and checks both documented execution modes. The full probe completed 270 checks with zero failures. |
| `PlatformJniProbe` SIGSEGV in `fieldBase` (`CORE-01`, `si_addr 0x18`) | Make rebuilds by modification time and nothing checked that inputs stayed fixed during a build. The next build repaired the library silently. Sanitizer campaigns ran on consistent builds of other tests, and the probe library was unsanitized, so the 8-byte stack overwrite was silent. Only the top frame was recorded. | `run.sh` routes every native build through `tools/mint_build_guard.py`, which fails a build whose dependencies changed while it ran with exit 3 and does not retry. Its unit test runs in the PR `ledger` level. [`mixed_layout_repro.sh`](QA-10/mixed_layout_repro.sh) rebuilds the mixed library from the working tree and requires the crash. |
| Quality reports never copied `build/ci-logs/*.log` or `*.xml` | The only artefact test used one literal file path. The glob path searched inside a directory named `*.log`, so every report showed `none recorded`, and the next run could overwrite the sanitizer logs. | `tools/mint_quality.py` globs the whole pattern from the repository root and redacts text copies like level logs. `test_glob_artefacts_are_recorded_with_copies` requires both logs, no `.txt`, an empty `*.xml` match and a redacted copy. It fails against the previous resolver with `[] != ['headless.log', 'state.log']`. |

The first rerun built `analysis_session.cpp` before the mixed code/data
classifier edit and built `invalidation_main.cpp` after that edit. The
resulting [red run](../../runs/phase-b-fixes-2026-12-16/report.md) passed 18 of
19 state tests. The source and object modification times confirmed the build
overlapped the edit. A fresh invocation rebuilt the changed producer and
preserved the original red report.

The next run passed all 19 state tests. It exposed two new `headless_batch`
timeouts while the host was also running an emulator. The FIFO and DEX probes
timed out at their 3 s and 5 s launcher deadlines. The FIFO still has no writer
and must exit with the expected regular-file error. All three focused container
checks passed under ASan and UBSan in 2.48 s total with the 30 s watchdog.
The full batch suite passed all 29 checks. The [next PR profile](../../runs/phase-b-regression-2026-12-16/report.md)
passed all 19 state and 17 headless tests with the watchdog change.

## `CORE-01` `fieldBase` SIGSEGV

The historical crash is classified as a build-integrity defect, not a
type-recovery defect. The `build/hostjni` `mintcore` library linked objects
compiled against two revisions of `memory_analysis.h`.

The timeline comes from the local OpenCode transcripts of the `CORE-01` and
`MEM-01` sessions. All times are UTC on 2026-12-14.

- 01:36: `MEM-01` adds two `u32` counters to `MemoryAnalysis`, so `sizeof`
  grows from 192 to 200 bytes.
- 01:52:19: `PlatformJniProbe` passes 250 checks.
- 01:52:24: a `mintcore` rebuild starts. An edit of `memory_analysis.h` at
  01:47:28 had made its dependents stale.
- 01:52:36: while that rebuild is compiling, the `MEM-01` session runs
  `git stash push -- memory_analysis.h memory_analysis.cpp` to check failures
  against `4dcfdf3`.
- 01:52:57 onwards: in at least six JVM runs, the probe stops at
  `fieldBase(...)+0xd0` with `SEGV_ACCERR` and `si_addr 0x18`. The Java
  frames are `nativeDecompileView` for completeness tokens and
  `nativeDecompiledC` for raw x86-64 `b8 07 00 00 00 c3`.
- 01:53:55: `git stash pop` restores the current files. The rebuild at
  02:00:06 repairs the library, and three runs pass 250 checks each.

`MemoryAnalysis::MemoryAnalysis()` is an inline member. `type_recovery.cpp`
compiled against the old header reserves 192 bytes for `preparedMemory`
directly below `loadSources` in the `recoverTypes` frame
([frame layout](QA-10/mixed-layout-plain/frame-layout.txt)). The linker keeps
the constructor from a current-layout object, and that constructor writes
`functionFingerprint = 0` at offset 192. The write clears
`loadSources.__begin_` after the vector is allocated. Every `fieldBase` index
is bounds-checked, but the corrupted vector reports a huge size, so
`loadSources[address]` on line 102 reads from `4 * address`. The emitter
supplies its memory sidecar, so SSA value 6 faults at `0x18`. When
`recoverTypes` prepares its own sidecar, `analyzeMemory` writes the
fingerprint over the pointer instead, giving a wild address.

[`mixed_layout_repro.sh`](QA-10/mixed_layout_repro.sh) reproduces this without
touching the tree. It builds `type_recovery.cpp` against the `4dcfdf3` header
and links it with the other current engine objects in sorted source order. It
runs a [minimal driver](QA-10/mixed_layout_driver.cpp) with two loads from one
base pointer in both sidecar modes, and runs `mint_headless` on the probe's raw
bytes. Each mixed binary is checked against a consistent binary built from the
same objects.

| Build | Consistent | Mixed |
| --- | --- | --- |
| [Debug, unsanitized](QA-10/mixed-layout-plain/summary.txt) | 3/3 pass; headless emits the `return 0x7` body | 3/3 SIGSEGV in `fieldBase` at `type_recovery.cpp:102`. lldb reports `0x0` (driver, supplied), `0x8` (headless, value 2), and the fingerprint (driver, prepared). |
| [ASan/UBSan](QA-10/mixed-layout-asan/summary.txt) | 3/3 pass | 3/3 `stack-buffer-overflow` WRITE of size 8 in `MemoryAnalysis::MemoryAnalysis()` at `memory_analysis.h:110`, called from `recoverTypes` `type_recovery.cpp:163`, at offset 672, the first byte past `preparedMemory [480, 672)` |

`type_recovery.cpp` has not changed since `78c459f`, so no product change was
made. The fix is in the build path. `guarded_build` in `run.sh` wraps every
`cmake --build`, including the `run.sh jni` build of `build/hostjni`, the tree
that held the crashing library. Before and after the build, it records `(mtime, size, inode)` for
sources, headers and CMake files. The build fails if a depfile dependency or
CMake file changed, or if a source file was added or removed. A stash push and
pop with identical final bytes still fails. The 9 cases in
`tools.tests.test_mint_build_guard` cover these cases and the negative ones:
an edit outside the build's dependencies, a `.java` edit, and propagation of
the command's own failure status. The guard would also have flagged the
overlapping state rerun described above.

Residual limit: direct `cmake --build` and Gradle `externalNativeBuild`
invocations outside `run.sh` are still unguarded. The guard detects an
overlapping edit; it does not prevent another session from editing a shared
working tree.

## PR gate on 2026-12-21

One run, with no rerun:
`python3 tools/mint_quality.py run --profile pr --report-name qa10-pr-gate-2026-12-21`.
It used a copy of `quality/levels.json` that differed only in the
`host-acceptance` build directory, `build/qa10-b`, and log directory,
`build/qa10-b-logs`. The [report](../../runs/qa10-pr-gate-2026-12-21/report.md)
records revision `4dcfdf3` with a dirty tree and engine identity `2aa769cb…`,
and passed in 150 s.

- `ledger`: passed in 13.9 s. All 9 `test_mint_build_guard` cases passed.
- `host-acceptance`: ASan/UBSan, `run.sh ci`, passed in 136.4 s.
  - The state suite passed 19/19.
  - The headless and ELF64 CTest selection passed 17/17.
  - The release guard passed 11 tests, and the support-matrix verifier
    passed 4.
  - Both guarded builds printed `592 build inputs stable during the build`.
  - No test was skipped or retried. The headless selection took 101.7 s of
    wall time. The longest tests were `production_elf64_corpus` at 52.0 s and
    `headless_batch` at 21.1 s.

That report predates the artefact fix and still shows `none recorded`. Its CI
logs and JUnit file are kept in [`QA-10/pr-gate`](QA-10/pr-gate/). The guard
code was tidied during the run: its default roots now resolve against the
repository instead of the working directory. `run.sh` already runs from the
repository root, so this did not change the guard's behavior during the run.
