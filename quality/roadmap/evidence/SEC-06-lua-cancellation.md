# SEC-06 · Lua permissions and cancellation

Scripts use a read-only Program by default. The CLI edit flag and the Android
checkbox grant Program edits for the selected invocation. The scripting API
exposes no file, network, process or module loading capabilities. Rejected
edits preserve Program state. Each accepted edit uses an ordinary Program
transaction and remains undoable.

The VM checks cancellation together with execution budgets. Android **Stop**
sets a token specific to the active run. The workspace checks the token before
dispatching Lua and carries it through JNI for an already-running invocation.
A running CLI script checks the flag set by SIGINT and reports cancellation
with status 130.

- The `lua` CTest passed under ASan and UBSan. It checks denied edits, allocator,
  output and instruction limits, cancellation on the eighth live poll, a fresh
  invocation after cancellation and persistence after an authorized edit.
- The full `PlatformJniProbe` passed 270 checks with Java 17. It confirms that a
  cancelled token rejects a pending authorized edit and that a subsequent run
  with a cleared token executes normally.
- `WorkspaceOpeningUiTest.luaEditsRequireOptInAndStopCancelsTheQueuedRun`
  passed on the disposable Android 33 ARM64 emulator after a queued cancellation
  was made explicit at the Java dispatch boundary. It exercises the Android
  permission dialog, default denial, explicit opt-in, preservation of the
  prior edit and the cancellation report.

An earlier APK had updated Java and JNI callers alongside an older compiled
Lua runtime in its ARM64 library. The UI probe exposed the mismatch. The
runtime object was rebuilt, and the device probe was extended to assert a
cancelled token directly across JNI as well as through the Stop button.
The rebuilt APK passed both the direct JNI token check and the Android Stop
journey in the same instrumentation test. The activity recovery test also
passed in that run.
