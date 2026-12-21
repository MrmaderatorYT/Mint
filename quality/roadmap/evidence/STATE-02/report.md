# STATE-02 — fault injection at every save/import/archive/restore/export phase

Owner: `roadmap_b_state_02`. Scope: local persistence, repo-owned fixtures.

## What changed

### Product

- `Session::exportPatchedCopy` (`app/src/main/cpp/mint/program_session.cpp`) is now a
  transaction. The copy is built in a sibling `mkstemp` temporary and published with
  `link(2)` on host builds or `renameat2(RENAME_NOREPLACE)` on Android. Both are
  atomic and refuse an existing name. Failed operations report the stage and
  storage error. Publication is the commit point. The directory `fsync` is best
  effort after commit.
- `Session::attachProject` + new `Session::rollbackImport` (same file, declared in
  `session.h`): the import validates the candidate before adopting it (unchanged), and
  a failure in the republication half — image rebuild, analysis, or an injected fault —
  now returns the session to the project it had instead of leaving the imported overlay
  without an analysis. Previous overlay, patched image, signature library and analysis
  are rebuilt from the previous file, the caller gets
  `import rolled back, previous program preserved`, and a retry installs exactly the
  refused revision. The imported file itself is not rolled back: it is a complete
  revision already committed by rename.
- No Program format change, no archive-format change.

### Tests only

- `app/hosttest/shim/project_io_test_hook.h` — host-only injection points for the import
  republication and for the export copy/sync/publish. Enabled by
  `MINT_HOST_TEST_PROJECT_IO` on `program_session.cpp` in `app/hosttest/CMakeLists.txt`.
- `app/hosttest/program_recovery_main.cpp` — export write/sync/publish/denied/existing
  cases, both export death points, import short read / denied permission / failed
  binding write / failed republication, both import death points, the no-directory-fsync
  case, and the no-checksum read-back case.
- `app/src/test/java/com/ccs/mint/ui/ProjectArchiveTest.java` — full destination,
  provider disconnect mid-restore, denied project storage, corrupt entry CRC.

## Guarantees asserted, and the weak ones stated

- Save and import publish by `rename`. Export publishes atomically with an
  operation that refuses an occupied destination.
- A directory that cannot be opened for `fsync` still commits a save and an export: the
  guarantee is the rename/link, the directory entry stays best effort.
- The Program format has **no** checksum. A truncated or structurally invalid project is
  refused; a byte flip that leaves a valid value is accepted silently, and the test
  asserts the flipped value reaching the effective instruction instead of a checksum
  that does not exist. The derived cache (CRC32) and the archive (SHA-256 per member,
  plus the ZIP CRC on read-back) do carry integrity checks and are refused.

## Verification

```sh
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/hosttest/mint_program_recovery_test
cd build/hosttest && ctest -L prod003
./gradlew :app:testDebugUnitTest --offline --rerun-tasks
```

- `program_recovery.log` — exit 0, all groups including the new import/export ones.
- `prod003-ctest.log`, `archive-unit.log` — subsystem suites.
- Note: an earlier prod003 run failed three corpus tests that were green again after
  rebuilding. Cause was stale objects (`function.h`/`cfg.h` layout changed by another
  task and the incremental build reused dependents). The recorded logs are from the
  rebuilt tree; the reports-only `program_recovery` binary reproduces identically
  before and after that rebuild.
- Mutation check: with the pre-STATE-02 export body the first export case fails
  (`export fails at 'write export'`); with `return status;` in `attachProject` the import
  case fails (`a failed import republication is reported as a rolled-back import`); with
  the `ProjectArchive.restore` staging cleanup removed 12 archive tests fail.

## Limits

- Injection points are host-test only; the Android build has no synthetic switch.
- Process death is proven at file boundaries only (before/after rename for save and
  import, mid-copy and after publication for export). Death inside the post-commit analysis is
  covered by the rollback path.
- Restore (archive import) is exercised on the JVM; the shared archive-validation and
  staging logic is the same code the device path calls, but no device run is claimed here.
- No checksum on the Program format (see above).
- Undo history stays session-only and is lost by an import, like any Program replacement.

## Phase B revalidation · 2026-12-16

The archive transfer now finishes the local staging copy and checks whether
the selected destination is empty before opening its write stream. Project
management and archive tests passed under strict Gradle verification. See
[STATE-10](../STATE-10/report.md) for the focused backup tests.

`app/src/androidTest/run_process_death.sh` passed on the disposable Android 33
ARM64 emulator with the rebuilt app. The first invocation committed and killed
the process. The second reopened in a new process, rebuilt a corrupt cache,
exported the patched bytes and verified that the source and durable Program
remained byte-identical. The previous build failed the export at publication
with `Permission denied` in the same test.

The Android provider transfer can still be interrupted after a new destination
has been opened. The complete archive/restore process-death matrix and a device
provider run with denied access, disconnect and full destination remain open.

### Patched export in Android app storage

`ProgramProcessDeathTest#reopenInNewProcess` on Android 33 reproduced `publish export:
Permission denied` when publishing an export in the app's private cache directory.
The Android path now calls the kernel's `renameat2(RENAME_NOREPLACE)` directly.
The direct syscall avoids a Bionic symbol introduced in API 30. The source passes
NDK 28.2 compilation checks for ARM64 and x86-64 at Mint's minimum API 26. The
ARM64 object imports `syscall` and has no dependency on `link` or Bionic
`renameat2`. If the filesystem or kernel refuses no-replace publication, the
export fails and removes its staging file.

The host recovery suite injects unavailable syscall support and an independent
writer creating the destination during the final file sync. The tests check that
the error identifies publication, the competing file and source remain
byte-identical, and staging is removed.

```sh
ctest --test-dir build/state07-asan --parallel 2 -R '^(program_recovery|program_platform)$' --output-on-failure
```

Both suites passed with ASan and UBSan in 18.55 seconds total.

## Archive transfer faults on the device · 2026-12-21

This closes the three items left open on 2026-12-16:

- process death during archive creation and restore on the device;
- a policy for an SAF destination that is only partly written;
- real document-provider faults through `ContentResolver`.

The policy is in [state-transactions.md](../../../../docs/production/state-transactions.md),
section 6, "Interrupted transfers".

### Defects found and fixed

1. **A torn backup could restore as valid.** `ZipInputStream` stops at the first byte
   that is not a local header. A copy cut anywhere after its last member therefore
   restored, because every member was complete and verified. `restore` now reads to
   the end of the stream. It requires one end record that counts the members, a central
   directory that matches each member's name, CRC, sizes and offsets, and no trailing
   bytes. Anything else is `Incomplete project archive`. Archives from earlier builds
   carry the same records and still restore.
2. **A dead restore could leave a visible project.** The old stage name
   `import-project-<digits>` matched the project-id pattern. A death after `input.bin`
   was staged left a project that was listed and could be opened. Stages are now
   `.import-project-*`; a dot is never valid in a project id. A sweep handles stages
   from dead processes and legacy names.
3. **A raw restore could be half-adopted.** Project settings (name, raw mapping) were
   written only after the first full open. A death or a cancel in that window left a
   published raw project that could not be opened. Settings are now committed under a
   journal (`<stage>.target`) before the atomic publication. The sweep abandons them
   when that publication never happened.
4. **A removal could be reported that never happened.** `DocumentsContract.deleteDocument`
   returned `true` while the provider was dying, because `ContentResolver.call` swallows
   the dead binder. Mint then said the incomplete file was removed while it stayed.
   This was reproduced on the device in `backup:provider-death`. Removal now counts
   only when the document can no longer be opened.
5. **A provider stream could fail without being noticed.** It was closed without
   `fsync`. Closing a descriptor does not report a failed write-back. The destination
   stream now calls `fsync` before closing; `EINVAL`/`EROFS` from pipes are tolerated.
   The backup then reads the destination back with SHA-256 and compares the length.
   Any failure after the destination was opened removes the document and reports
   whether that worked. A failure before opening never touches it.

Android fact recorded, not a Mint defect: a provider process that dies while Mint holds
its descriptor makes Android kill Mint too, with
`ApplicationExitInfo.REASON_DEPENDENCY_DIED` ("depends on provider ... in dying proc").
The first provider-fault run lost the instrumentation process this way. Non-fatal
provider failures (`EIO`) are therefore in the fault suite. Provider death is in the
process-death matrix, which accepts either outcome and checks the result in a new
process.

### Test seams

- `ProjectArchive.Checkpoint`/`Stage` gives the device test deterministic SIGKILL
  points. Product code passes `Checkpoint.NONE`.
- The test APK ships a real `DocumentsProvider`
  (`app/src/androidTest/java/com/ccs/mint/provider/`). It runs in its own process
  (`:faultdocuments`) under the test UID and is protected by `MANAGE_DOCUMENTS`.
  Mint reaches it only through `ContentResolver`, Binder and a URI grant.
- Its fault modes:
  - refusal (`SecurityException`);
  - appfuse proxy descriptors that return `ENOSPC` or `EIO` after N bytes;
  - self-kill after N bytes, written or read;
  - a pipe that silently keeps a prefix;
  - a pipe that ends cleanly after N bytes.

### Verification

- APKs on `emulator-5560` (AVD mint33, Android 33 arm64): `app-debug.apk`
  `2306865b0fcbbddf444673d6634d80b6728d253246586379744d5e7f3e584f47` and
  `app-debug-androidTest.apk`
  `b76bb0ec19ab9ae4ab85391247b06eb4b9fa6e52abd1e7c2b46cef0ef3145c79`.
  The installed copies were hashed on the device and are identical.
  Build command:
  `./gradlew --no-daemon :app:assembleDebug :app:assembleDebugAndroidTest -Pandroid.injected.build.abi=arm64-v8a`.
- `ANDROID_SERIAL=emulator-5560 MINT_ARCHIVE_LOGS=quality/roadmap/evidence/STATE-02/archive-device sh app/src/androidTest/run_archive_process_death.sh`
  passed 13 death points and `ProjectArchiveProviderFaultTest`, 9 tests:
  [archive-device/summary.log](archive-device/summary.log).
  - Death points:
    - backup: staging, staged, opened, partial (killed after 64 KiB had reached the
      provider), closed, verified, provider-death;
    - restore: manifest, input, validated, prepared, published, provider-death.
  - Each point is checked in a new process:
    - the committed project is byte-identical;
    - no stage is listed;
    - the sweep removes only dead stages, staged files and abandoned settings, and an
      unrelated cache file stays;
    - a destination from before `closed` is refused as incomplete, and from `closed`
      on it restores the committed edits;
    - a published restore reopens with its settings;
    - every other restore retries to READY;
    - the Android exit reason matches the kind of death.
  - An earlier full run also passed. The host disk filled during it, QEMU paused the
    VM until space returned, and the run was resumed with `adb emu avd start`. Its logs
    are kept in [archive-device-run1-vm-paused](archive-device-run1-vm-paused/summary.log).
    In that run Android killed Mint with the provider (reason 12). In the clean run
    Mint survived and reported that the torn file could not be removed. Both branches
    are asserted.
- Provider faults (semantic, positive and negative), each checking the message, the
  committed project, the provider's bytes and a retry:
  - a verified backup restores;
  - a revoked grant is denied before writing (backup) and creates nothing (restore);
  - a provider that refuses writes leaves the document alone;
  - `ENOSPC` after 64 KiB reports a full destination and removes the partial document;
  - `EIO` after 64 KiB reports a disconnect and removes the document (backup); on
    restore it creates nothing and the retry restores;
  - a pipe that keeps a prefix fails the read-back;
  - a pipe that ends at the central directory is incomplete.
- `ANDROID_SERIAL=emulator-5560 sh app/src/androidTest/run_process_death.sh` passed:
  [regression/device-program-process-death.log](regression/device-program-process-death.log).
- `ProjectArchiveDeviceTest` and `WorkspaceViewModelRecoveryTest` passed 3/3 on the
  emulator: [regression/device-archive-workspace.log](regression/device-archive-workspace.log).
- `./gradlew --no-daemon :app:testDebugUnitTest` passed 112 tests in 12 classes,
  including `ProjectArchiveTest` 44/44:
  [regression/jvm-unit.log](regression/jvm-unit.log). `--offline` was dropped because
  the `com.android.library` plugin marker was no longer in the local Gradle cache.
  Strict verification stayed on, and `gradle/verification-metadata.xml` is unchanged.
- Mutations, with the source restored afterwards
  ([regression/archive-mutations.log](regression/archive-mutations.log)):
  - without the end check, 3 tests fail;
  - without the read-back, 1 fails;
  - with a visible stage name, 1 fails.
- `app/hosttest/run.sh archive` (ArchiveJniProbe, real JVM and native engine) passed
  115 checks: [regression/host-archive-jni.log](regression/host-archive-jni.log).
- `ctest --test-dir build/hosttest -R '^program_recovery$'` passed after the rebuild:
  [regression/host-program-recovery.log](regression/host-program-recovery.log).

### Limits

- If Mint itself dies after opening the destination, the partial document cannot be
  removed, because the transient grant goes with the process. It is only detectably
  incomplete: every prefix is refused on restore. The fault provider runs in the test
  APK; no third-party provider (Drive, an SD card) was used.
- When the provider dies mid-backup, Mint either dies with it (Android's rule) or
  reports the loss. Which one happens depends on timing, so the matrix asserts both.
- A full disk on Mint's own storage during restore staging is not injected on the
  device. It goes through the same stage cleanup that the JVM tests cover.
- Orphaned restore settings are cleaned only through the journal. A death after the
  settings commit and before the journal exists cannot happen, because the journal is
  written first.
- The patched-binary SAF export (`WorkspaceActivity.exportPatchedTo`, `"wt"`) does not
  use this transfer policy. It has no sync, read-back or removal of a torn document.
  It is a separate transfer path and is not claimed here.

## Document exports on the device · 2026-12-21

This closes the limit stated above: the patched-binary export did not use the
transfer policy. Its policy is in
[state-transactions.md](../../../../docs/production/state-transactions.md),
section 6, "Document exports".

### Defect

`WorkspaceActivity.exportPatchedTo` opened the picked document with `"wt"`,
which truncates it at once. It then streamed the export with no sync, no
read-back and no cleanup. A failure left a torn file, and the message only said
the file "may be incomplete", even when nothing had been written. If the user
picked an existing file, a failed export destroyed its previous content. A
provider that silently kept a prefix was reported as success. The pseudo-C
report (`writePseudoCReport`) and the version-tracking save
(`trackingDocument(…, true)`) used the same truncate-then-stream code.

### Fix

All three now go through one helper, `DocumentExport.export`, with
`ProjectTransfer.exportDocument`. Only the code that produces the staged file
differs: `exportPatchedCopy`, the report text, or `comparison("save")`.

- The content is complete in `cache/mint-export-*.staged` before the document
  is touched.
- An empty document gets the copy. The stream is synced before closing
  (`EINVAL`/`EROFS` accepted), then the document is read back by SHA-256 and
  length. On failure the document is removed, and the removal counts only once
  the document can no longer be opened.
- **Overwrite decision.** A document that holds data is the user's own choice
  to replace it, so the export proceeds. Its content is first copied privately
  (`*.previous`, keeping 32 MiB of Mint's storage free). If the export fails
  after opening, that content is written back and verified. Such a document is
  never deleted, because a provider may keep its earlier revisions.
- **Truncation.** The export opens with `"wt"`. The data is fully staged by
  then, so truncating no earlier is not possible. `"w"` is not an alternative:
  on Android 33 a provider-served file opened `"w"` keeps the old tail, and
  the device suite checks this.
- **Messages.** Every failure message is "Export failed:" (or "Save failed:")
  plus the reason and what the file now holds:
  - not changed;
  - the incomplete file was removed;
  - the incomplete file could not be removed, so delete it;
  - it keeps its previous content;
  - the previous content could not be put back, so it may be incomplete.
  No failure is reported as success.
- **Leftovers.** A dead export leaves staged files, previous copies and native
  `*.staged.tmp.*` files. The next export sweeps them; files of an export still
  running are kept.

### Verification

- **APKs.** On `emulator-5560` (AVD mint33, Android 33 arm64), installed and
  hashed on the device: `app-debug.apk`
  `0e732a0baff56f7e7d7fca56985ec110f748ba0b2d04d96b7fdf7e781d38fac6` and
  `app-debug-androidTest.apk`
  `bcfef5a1b217ceaebe03ef0a33c1e5eb2f3dc2b1095501fd7f7a88c964d32811`. Built with
  `./gradlew --no-daemon :app:assembleDebug :app:assembleDebugAndroidTest -Pandroid.injected.build.abi=arm64-v8a`.
  Comments were edited after this build. Recompiling all three Java tasks
  afterwards produced byte-identical class files (75 compared).
- **Device matrix.** `ANDROID_SERIAL=emulator-5560 MINT_ARCHIVE_LOGS=quality/roadmap/evidence/STATE-02/export/archive-device sh app/src/androidTest/run_archive_process_death.sh`
  passed all 17 death points (the 13 backup and restore points plus four export
  points) and both fault suites, `OK (20 tests)`:
  [export/archive-device/summary.log](export/archive-device/summary.log).
  - The export points are `export:staged`, `export:opened`, `export:partial`
    (64 KiB into a new document) and `export:overwrite` (64 KiB into replacing
    a 100 KiB file).
  - Each is checked in a new process:
    - Mint was SIGKILLed (exit reason 2);
    - the committed project and source are byte-identical and keep their edits;
    - the private leftovers are exactly one staged file, plus the previous copy
      for an overwrite, and the sweep removes them, leaving an unrelated file;
    - the document is empty, or a 64 KiB prefix of the export, and an
      overwritten one no longer holds its previous content;
    - a retry through the product path leaves exactly the export.
  - In this run Android killed Mint together with the provider at
    `backup:provider-death` (reason 12), and Mint survived `restore:provider-death`.
    Both branches are asserted, as before.
- **`PatchedExportProviderFaultTest`, 11 tests, in the same run.** Each checks
  the message, the provider's bytes, the committed project and private staging:
  - a verified export, byte-equal to `exportPatchedCopy` output;
  - a revoked grant (unchanged, then a retry);
  - refused writes over an existing file (unchanged);
  - `ENOSPC` and `EIO` after 64 KiB (removed; the provider stayed up);
  - a pipe that keeps a prefix (read-back mismatch, removed);
  - `"w"` keeps the old tail on Android 33;
  - replacing a longer file (exact);
  - `ENOSPC` while replacing a 4 KiB file (put back and verified, then a retry);
  - `EIO` while replacing a 100 KiB file (put-back failed: reported, not deleted,
    then a retry);
  - a text report through the same helper.
- **Program process death.** `ANDROID_SERIAL=emulator-5560 sh app/src/androidTest/run_process_death.sh`
  passed: [export/device-program-process-death.log](export/device-program-process-death.log).
- **Device archive and workspace tests.** `ProjectArchiveDeviceTest` and
  `WorkspaceViewModelRecoveryTest` passed 3/3:
  [export/device-archive-workspace.log](export/device-archive-workspace.log).
- **JVM suite.** `./gradlew --no-daemon :app:testDebugUnitTest` passed 127 tests
  in 13 classes with 0 failures, including `DocumentExportTest` 15/15 and
  `ProjectArchiveTest` 44/44:
  [export/jvm-unit.log](export/jvm-unit.log). Strict verification stayed on, and
  `gradle/verification-metadata.xml` is unchanged.
- **Mutations** ([export/export-mutations.log](export/export-mutations.log)), with
  the source restored each time:
  - no put-back: 3 JVM tests fail;
  - no private copy of the previous file: 6 fail;
  - no read-back: 3 fail;
  - on the device, `"w"` instead of `"wt"`: 2 of 11 fail
    ([export/mutation-w-mode-device.log](export/mutation-w-mode-device.log)). The
    read-back still caught the old tail and the previous file was put back.
- **Host probe.** `app/hosttest/run.sh archive` passed 115 checks after the
  ProjectArchive changes: [export/host-archive-jni.log](export/host-archive-jni.log).

### Limits

- A torn export cannot be recognised later. A patched binary, a report and a
  pairs file have no end record. If Mint dies mid-write, the user never sees a
  success message, but a torn file stays where the user put it.
- If Mint dies while replacing a file, the previous content is gone from the
  document. Its private copy cannot be written back without the grant that died
  with the process, and the next export's sweep removes it.
- If the put-back also fails, the document may be incomplete, and the message
  says so. It is not deleted.
- The fault provider runs in the test APK; no third-party provider was used.
  The `"w"` result is the platform's own `ParcelFileDescriptor.parseMode` on
  Android 33. A provider that ignores `"t"` is caught by the read-back.
