# STATE-03 — recovery after process death and cold start

## Phase B revalidation · 2026-12-16

An isolated Android 33 ARM64 emulator ran the preference-failure recovery
test and both archive tests successfully. The initial process-death run
recovered edits and compared the reopened session with a fresh analysis. Its
final patched-copy export failed at publication with `Permission denied`.
The export implementation now publishes the complete staged copy atomically on
Android. See [STATE-02](STATE-02/report.md) for the native regression tests.
The repeat completed both phases on that emulator. The first process died by
design. The second verified the fixture in a different process, compared the
restored and rebuilt results to a fresh full oracle, then exported the patched
bytes without changing the committed Program or its source.

The Android workspace scenario passed background/resume, rotation and Activity
recreation. It waits for the saved comment to appear in Pseudo-C before
comparing the restored project, selected address, pane and rendered text.
Earlier attempts reached a System UI ANR dialog or timed out during workspace
rendering. A real Android memory-pressure termination remains a separate
qualification case.

Historical host validation by `roadmap_b_state_03`. Scope kept to local persistence and repository-owned
fixtures. Device lifecycle is out of host scope (AGENTS.md), so this task proves the
process-death half with real child kills and states below exactly which lifecycle
events stay device-unproven.

## Contract

Roadmap section 7 (STATE-03): saved edits must not be lost after a process death, and an
unsaved state or an unfinished operation needs an explicit recovery policy. The policy is
now explicit in code, surfaced to callers and asserted by tests:

- the last published revision is authoritative; a confirmed edit is already in it;
- `.tmp.XXXXXX` leftovers of a killed `Program::save` or cache write are only ever
  reported, never read, so they cannot outvote the overlay;
- leftovers are never deleted automatically (they stay as evidence);
- undo/redo history is session-only and reports `nothing to undo` after a cold start;
- a cache from the previous revision, or a torn one, is a miss: full discovery runs with
  `cache not used` and its result is the oracle.

API: `Session::interruptedTransactions()`, `Session::recoveryText()`, the `recovery`
headless command and the recovery tail of `summary`, `MintSession.recoveryText()` (JNI
`nativeRecoveryText`) and the workspace log line on a reopen with something to report.

## Changed files

- `app/src/main/cpp/mint/session.h` — recovery API and the `interrupted_` member.
- `app/src/main/cpp/mint/program_session.cpp` — own-temporary scan (sorted, capped,
  unreadable directory is empty), scan on Project bind and on import rollback,
  `Session::recoveryText()`.
- `app/src/main/cpp/mint/session.cpp` — clear the list in `beginOpen()`.
- `app/src/main/cpp/jni/mint_session_jni.cpp` — `nativeRecoveryText`.
- `app/src/main/java/com/ccs/mint/core/MintSession.java` — `recoveryText()`.
- `app/src/main/java/com/ccs/mint/ui/WorkspaceActivity.java` — log the policy line when a
  reopened project has an unfinished file.
- `app/hosttest/headless_main.cpp` — `recovery` command, `summary` tail,
  `MINT_TEST_STOP_AT=write|before-rename|after-rename` SIGSTOP hooks.
- `app/hosttest/CMakeLists.txt` — `MINT_HOST_TEST_PROGRAM_SAVE` for the headless tool and
  the `project_process_death` CTest entry.
- `app/hosttest/project_process_death_test.py` — new driver, real kills plus cold starts.
- `app/hosttest/program_recovery_main.cpp` — `recoveryNote()` positive/negative test.
- `docs/production/state-transactions.md` — section 7 and the extended limits.

## Tests

Narrow target first, then the subsystem suite. Engine built with ASan+UBSan
(`build/hosttest`, `-DMINT_HOST_SANITIZE=ON`).

```
$ cmake --build build/hosttest --target mint_program_recovery_test -j8
[100%] Built target mint_program_recovery_test

$ ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/hosttest/mint_program_recovery_test
randomized edit sequence: 24 accepted, 16 rejected, 15 injected faults
Program recovery passed: ENOSPC write/sync/rename, failed edit/undo/redo, legacy migration,
rejected binding without writes, SIGKILL at publication, corrupt and unwritable cache,
failed derived publication, partial cache publication, randomized edit/undo/redo/reopen,
export write/sync/publish/denied/two deaths, import read/write/permission/publication and
two deaths, recovery note for own and neighbouring temporaries
exit 0
```

New assertions in that suite: a clean project reports nothing unfinished and states the
history policy; the project's own two temporary patterns are reported sorted; a
neighbour's `other.mint.tmp.*` in the same directory is not claimed; reporting does not
disturb the analysis. A second probe seeds 40 own temporaries with neighbours sorting
before and after them and asserts the report is the sorted first 32, that neither
neighbour is claimed, that a name past the cap is absent, and that the analysis is
unchanged. Reverting the cap to its old `readdir`-time form makes that probe fail at the
last entry, so it is sensitive to the order property.

```
$ ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    python3 app/hosttest/project_process_death_test.py build/hosttest/mint_headless
process death: partial temporary, complete temporary and published revision survive cold
start with confirmed edits, reported ignored leftovers, a refused stale cache and a
clean-analysis oracle
exit 0
```

The driver kills a real child. `mint_headless` is SIGSTOPped on a save boundary by
`MINT_TEST_STOP_AT` and then SIGKILLed there, so the boundary is deterministic rather than
timer-dependent. Per boundary it asserts: the killed value never appears (`add x0, 4:8`),
the confirmed patch survives (`add x0, 3:8`), the partial temporary is really short, the
published revision is really published (no temporary), the recovery line names the
leftover and the history policy, a valid cache still restores (`mode=restored`), a stale
cache is refused with `cache not used` and full discovery, the leftover is not consumed by
the reopen, `undo` answers `nothing to undo`, and eight views (`functions`, `listing`, `ir`,
`cfg`, `refs`, `decompile`, `types`, `json`) are byte-identical to an independent full
analysis of a cacheless copy.

Subsystem suite:

```
$ ctest -R 'project_process_death|program_recovery|program_cache|program_platform'
      Start 17: program_platform
 1/4 Test #17: program_platform ........... Passed   4.47 sec
      Start 18: program_cache
 2/4 Test #18: program_cache .............. Passed   4.73 sec
      Start 19: program_recovery
 3/4 Test #19: program_recovery ........... Passed   2.70 sec
      Start 112: project_process_death
 4/4 Test #112: project_process_death ..... Passed   6.69 sec
100% tests passed out of 4
```

First attempt at that command failed `program_platform` and `program_cache` with an ASan
stack-buffer-overflow inside `Session::beginOpen()`: both test objects were stale against
the changed `Session` layout. Rebuilding the two targets fixed it with no code change. The
JNI target also needed the same.

```
$ cmake --build build/hostjni --target mintcore -j8
[100%] Built target mintcore
```

```
$ ./gradlew --offline :app:compileDebugJavaWithJavac -q
Note: Some input files use or override a deprecated API.
exit 0
```

The offline Gradle cache was present; the Java side (`MintSession.recoveryText()`,
`WorkspaceActivity` log line) compiled.

## Limits

- Device lifecycle stays unproven here by AGENTS.md scope: rotation, background/foreground,
  activity recreation and a real low-memory kill need a device. They all funnel into the
  on-disk policy proven above; the Android surfacing is compile-checked only. Device
  journeys belong to QA-08, not this task.
- Death in the middle of post-commit analysis is covered by the rollback path (STATE-01),
  not by a killed process.
- Leftovers are reported but never removed, so a long-lived project directory accumulates
  abandoned temporaries until a cleanup pass exists.
- The report is capped at 32 names. The cap is applied *after* sorting, so the reported
  set is the first 32 by name and never depends on `readdir` order; a probe that seeded 40
  own temporaries asserts exactly that. The count line therefore states 32 even when more
  files exist, so it is "at least" beyond the cap rather than an exact total.
- `MINT_TEST_STOP_AT` is a host-test switch on `mint_headless` only.
- The `mode=restored` expectation on the unpublished boundaries holds while a
  metadata-only overlay keeps the cache dependency identity; a cache-key change would need
  the assertion revisited.

## Low-memory termination · 2026-12-21

Worker `roadmap_b_state_03`. Disposable emulator `emulator-5560` (AVD `mint33`,
`google/sdk_gphone64_arm64/emu64a:13/TE1A.240213.009`, 2 GB RAM, 1.5 GB zram swap).
No physical device was used.

### What ran

The new driver, `app/src/androidTest/run_low_memory_kill.py`, runs one user
journey. lmkd chooses the victim. The driver never sends a signal to Mint.

1. It seeds a raw AArch64 saved project (`mov x0, #7; ret`) in Mint's private
   storage with `run-as`. Mint is force-stopped before seeding.
2. It launches Mint through the launcher intent and taps "Continue Low-memory
   fixture". In the real, non-instrumented workspace process it long-presses the
   0x1000 row, chooses Comment, types the comment and presses Save. It then waits
   for the listing (`; <comment>`) and Pseudo-C (`User comment: <comment>`) to show
   the comment. It also requires `program.mint` to contain the comment before
   anything is killed.
3. It opens Project actions → Edit → Edit current address → Comment again. The
   dialog opens with the saved value. It replaces the text and leaves the dialog
   open without saving.
4. It presses Home, opens Settings and presses Home again.
5. It runs `app/src/androidTest/lowmemory/mint_memory_pressure.c`, built with the
   NDK, from `adb shell`. The helper raises its own `oom_score_adj` to 1000 and
   grows incompressible anonymous memory in 32 MiB steps. It keeps touching every
   page, so zram cannot absorb the load. The helper stops as soon as the Mint pid
   disappears.
6. It requires lmkd's `Kill 'com.ccs.mint' (<pid>)` line and an
   `ApplicationExitInfo` record with `reason=3 (LOW_MEMORY)` for that exact pid.
7. It cold-starts through the same launcher intent and checks the restored
   workspace, the project files and a negative control.
8. It restores Mint's storage to its previous state. That run left `files/` with
   only `profileInstalled` and `shared_prefs/` empty, as before.

The instrumented step, `LowMemoryKillDeviceTest#verifyAfterLowMemoryKill`, did
not run. The installed test APK predates it and the APK could not be rebuilt (see
below), so the run used `--no-instrumented-verify`.

```
$ ANDROID_SERIAL=emulator-5560 python3 app/src/androidTest/run_low_memory_kill.py \
    --evidence quality/roadmap/evidence/STATE-03/low-memory-kill --no-instrumented-verify
workspace process: pid=8870
confirmed edit: listing shows '00001000  e0 00 80 d2   mov x0, #7   ; lmk_saved_426667af'; program.mint holds it (111 bytes)
unconfirmed edit: Comment dialog left open holding the replacement text
backgrounded: pid=8870 oom_score_adj=700 lru=['#26: prev   LAST ---- 8870:com.ccs.mint/u0a174 act:activities|recents']
pressure: Mint pid 8870 gone after 31.6s; helper oom_score_adj=1000 at held 1248 MiB
lmkd: 14 kills during pressure; Mint: Kill 'com.ccs.mint' (8870), uid 10174, oom_score_adj 700 to free 10156kB rss, 82548kB swap; reason: low watermark is breached and swap is low (135848kB < 150912kB)
exit-info: pid=8870 reason=3 (LOW_MEMORY)
cold start: Warning: Activity not started, its current task has been brought to the front; LaunchState: COLD; Activity: com.ccs.mint/.ui.WorkspaceActivity
restored: pid=10132 title='Low-memory fixture' pane=Pseudo-C, comment shown, Pseudo-C identical to before the kill, no dialog, unconfirmed text absent
on disk: program.mint holds the confirmed comment only; files=['.', '..', 'input.bin', 'program.mint', 'program.mint.analysis']
instrumented verification: NOT RUN (--no-instrumented-verify)
negative control: restored pid=10132 reason=10 (USER REQUESTED) after its replacement, not LOW_MEMORY
result: PASSED WITHOUT INSTRUMENTED VERIFICATION
exit 0
```

Logs are in [STATE-03/low-memory-kill](STATE-03/low-memory-kill/):
`summary.txt`, `lmkd-kills.txt`, `exit-info.txt`, `process-lifecycle.txt` and
`ui-after-cold-start.txt`.

### Why the kill was a real low-memory kill

- lmkd wrote the kill line itself, with its reason: `low watermark is breached and
  swap is low`.
- `lmkd-kills.txt` shows the 14 kills in descending `oom_score_adj` order: cached
  apps from 985 down to 900, then `googlequicksearchbox:search` at 800, then Mint
  at 700. That is lmkd's own victim choice. Mint was the "previous" background app
  (`prev LAST`), not foreground or perceptible.
- ActivityManager logged `Process com.ccs.mint (pid 8870) has died: prev LAST` and
  `am_proc_died ... 700`. `dumpsys activity exit-info` recorded
  `pid=8870 ... reason=3 (LOW_MEMORY)`.
- Negative control: the restored process 10132 was then force-stopped. It is
  recorded as `reason=10 (USER REQUESTED) subreason=21 (FORCE STOP)`. The check is
  per pid and tells the two kinds of death apart. It does not just accept any
  LOW_MEMORY record.
- The same session produced the same result in other attempts. An earlier full run
  of the driver killed pid 7230 at `oom_score_adj 900` (cached). Two manual
  prototype runs killed pids 5042 (Welcome only) and 5750 (the same project and
  edit flow). Every attempt that reached memory pressure ended in an lmkd kill
  recorded as LOW_MEMORY, after 30–120 s and 1.1–1.25 GiB of helper memory. Those
  records are also in `exit-info.txt`.
- One more attempt failed before reaching the journey: a read-back race in the
  `run-as` write helper. The driver now polls the read-back. That run's cleanup
  restored the storage.

### What recovered and which policy applied

- **Confirmed edit (policy 1).** The comment was in the published `program.mint`
  before the kill, and it was there after it. The cold-started process showed it
  in Pseudo-C.
- **Navigation state (policy 7, new).** Android restored the task from saved
  instance state into a new process. The log shows `LaunchState: COLD` and
  `WorkspaceActivity` without Welcome. The project title, the selected Pseudo-C
  pane and the rendered Pseudo-C text were identical to the screen before the
  kill.
- **Unconfirmed input (policy 7).** The open Comment dialog was not restored. Its
  replacement text appears neither on screen nor in `program.mint`.
- **Unfinished operation (policy 2).** No `program.mint*.tmp.*` file was left, so
  there was nothing to report. A kill in the middle of a save stays proven by the
  host SIGKILL boundaries above. lmkd cannot hit a sub-millisecond rename
  deterministically.

### Not proven yet, and why this is not a close

- **The APK under test is not the current tree.** The installed debug APK is the
  2026-12-14 21:36 build. Its `base.apk` sha256 is `8da9c524…6dbfb930`, the same as
  `app/build/outputs/apk/debug/app-debug.apk`. 26 app sources are newer than it,
  among them `WorkspaceActivity`, `WorkspaceViewModel`, `MintSession`,
  `session.cpp`, `program_session.cpp` and `mint_session_jni.cpp`.
- **The APK could not be rebuilt.** The Gradle user cache no longer has AGP 8.11.1,
  so `./gradlew --offline :app:assembleDebug` fails at plugin resolution. Online
  resolution then fails dependency verification for configuration `classpath`.
  `gradle/verification-metadata.xml` (SEC-08) has no checksums for
  `com.google.guava:guava-parent:33.3.1-jre` (`.pom`) or
  `org.junit:junit-bom:5.10.2` (`.module`). Gradle reports "Checksums are missing",
  not a mismatch. A lenient-verification build was refused, and the metadata was
  not edited.
- **`LowMemoryKillDeviceTest` has not run.** It checks the exit reasons through
  `ActivityManager.getHistoricalProcessExitReasons` for both pids. It also checks
  `recoveryText()` (`no unfinished save or cache write`, session-only history),
  that the first `undo` reports `nothing to undo` and equivalence with a clean full
  analysis of a cacheless copy (functions, CFG, IR, Pseudo-C, xrefs, types). It was
  only type-checked with `javac`, against `android-36/android.jar`, the 2026-12-14
  app classes, JUnit 4.13.2 and two `androidx.test` stubs.
- **Scope.** One small raw fixture, one comment edit, one emulator memory
  configuration. The victim ran at adj 700 or 900, never foreground. The return
  path was the launcher, which uses the same task restore as Recents.
- **Seeding.** Seeding writes SharedPreferences XML with `run-as`, so the journey
  needs a debuggable build. The driver refuses any device whose `ro.kernel.qemu` is
  not 1.

Next step: rebuild both APKs from the current tree once dependency verification
resolves, install them on `emulator-5560`, and run the driver without
`--no-instrumented-verify`.

## Current-tree rerun · 2026-12-21

The blocker above is resolved. A fresh Gradle process (`--no-daemon`) built the
debug and instrumentation APKs from the current tree with strict dependency
verification and an unchanged `gradle/verification-metadata.xml`; the earlier
"Checksums are missing" failure came from stale state in a long-running Gradle
daemon. Both APKs were installed only on `emulator-5560` with `adb -s`.

```sh
./gradlew --no-daemon :app:assembleDebug :app:assembleDebugAndroidTest -Pandroid.injected.build.abi=arm64-v8a
ANDROID_SERIAL=emulator-5560 python3 app/src/androidTest/run_low_memory_kill.py --evidence quality/roadmap/evidence/STATE-03/low-memory-kill
```

The run used base.apk sha256 `7ee4ced0807d87f49b6eaa3830abbdd5c7574069c747665f80e8a7550ee375ca`,
the APK built from the current tree. lmkd killed backgrounded pid 11075
(`oom_score_adj` 900, ApplicationExitInfo `LOW_MEMORY`). A cold start through the
launcher restored the workspace in pid 11749 with the same project, pane and
Pseudo-C. The confirmed comment was shown and present in `program.mint`, and the
unconfirmed dialog text was absent. `LowMemoryKillDeviceTest` passed
(`OK (1 test)`): recovery line, session-only undo and equivalence with a
cacheless analysis. The restored pid is recorded as `USER REQUESTED`, not
`LOW_MEMORY`. Result: `PASSED`. See [summary](STATE-03/low-memory-kill/summary.txt).
