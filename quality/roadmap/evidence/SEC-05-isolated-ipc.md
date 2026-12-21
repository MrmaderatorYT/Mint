# SEC-05 — isolated IPC, descriptor access, cancellation, service death, deadline

Task: roadmap section 10, `SEC-05 / P0`. Owner `roadmap_b_sec_05`.
Scope: repository-owned Android host code and its tests. Nothing on a Pixel, no user binaries.

Reached in this run: JVM unit suite (host), `SandboxProtocolParcelTest` and
`NativePluginSandboxTest` on an **API 33 arm64 emulator** (`google/sdk_gphone64_arm64`, userdebug,
`arm64-v8a`). Still unproven: a physical reference device, other vendor images, and the `x86_64`
host ABI — the APK carries both, only arm64 ran.

Google Play services AI content stream and out-of-scope work are untouched.

## Before: what the code actually guaranteed

Read first and found short in four separate ways.

| # | Finding | Consequence |
| --- | --- | --- |
| 1 | The HELLO handshake was a plain `transact` from `onServiceConnected`, i.e. on the **main thread**. The deadline is a `Handler.postDelayed` on that same main thread. | A worker that never answered HELLO blocked the deadline that was supposed to bound it: no timeout, no cancel, app stuck. "Every wait is bounded" was false for the one wait that matters first. |
| 2 | The deadline was armed **after** `bindIsolatedService` returned. | The bind itself was outside the bound. |
| 3 | The descriptor set was implied by parsing, with no declared count: two `createFromParcel` calls and a trailing-byte check. | A third descriptor was reported as an accidental "Invalid isolated command request" after the strings were parsed out of the wrong offset, not as a descriptor-count rule. Nothing tested it. |
| 4 | Cancellation, timeout and death each called `finish(...)` from a different place; `finish` was idempotent only through a `boolean` field, and the client-side rules were not testable off-device at all. | None of the "one use / one response / first reason wins / deadline disarmed" rules had a judge; a dropped guard only showed up on a device, if ever. |

## The change

The bounded lifetime of one call was extracted into `SandboxCall` — plain Java, no Android types, so
the rules are asserted on the JVM instead of only on a device. `SandboxPluginClient` keeps only
Android plumbing and now:

- **arms the deadline before the bind** and covers bind, handshake, descriptor exchange and result
  with it;
- **runs the handshake on its own single-use thread**, so a wedged worker blocks that thread instead
  of the main-thread `Handler` that carries the deadline;
- **declares the descriptor count on the wire** (`SandboxProtocol.VERSION` 1 → 2) and checks it in
  `SandboxProtocol.readRun` before a byte of either file is read;
- **accepts one response and keeps the first terminal reason**, so a late worker result cannot
  rewrite a cancellation or a timeout the user already saw;
- **always disarms the deadline on any terminal path** and notifies the owner exactly once, so no
  path can end a call silently or leave the worker bound.

`SandboxProtocol` now owns `readRun` (validated request value, with descriptor ownership) and
`checkDescriptor` (regular/read-only/size re-check at the worker). `SandboxPluginService` consumes
the request value, closes both descriptors in `finally`, and keeps the single-use `used` guard.

Wire format, before → after (`[callback][version]` unchanged):

```text
VERSION 1: [callback][version][binary fd][plugin fd][tail…]
VERSION 2: [callback][version][count=2][binary fd][plugin fd][tail…]
```

## Result: the contract that is now enforced

| Claim | Guard | Test that fails without it |
| --- | --- | --- |
| exactly one descriptor per side, never more, never stale | declared count, `descriptor()` slot counter, `sending()` precondition, single-use bound instance | `SandboxCallTest.exactlyTwoDescriptorsFitAndNeverAThird`, `SandboxProtocolParcelTest.aThirdDescriptorIsRefusedByTheDeclaredCount`, `.aShortBodyCannotBecomeARequest`, `.aSurplusFieldAfterTheCopyIsRefused` |
| the worker re-checks the handles | `checkDescriptor` before the session opens | `.theWorkerRejectsUnusableOrWritableHandles` |
| cancellation is observable at both ends | one `cancelled` reason, unbind destroys the worker | `NativePluginSandboxTest.cancellationEndsTheWaitStopsTheWorkerAndTheNextCallIsClean` |
| service death is a reported failure and the next call is fresh | per-cause reasons, unique instance name per call | `.nativeCrashIsContainedAndTheNextCallGetsAFreshWorker` |
| the deadline bounds the wait and leaves nothing behind | armed before bind, handshake off the main thread | `.theDeadlineBoundsTheWaitAndLeavesNoWorkerBehind` |
| deadline ≠ quota, and no hard limit is claimed | docs only, on purpose | `docs/production/security-model.md`, matrix cell — no test can assert a limit that does not exist |

## Tests

`app/src/test/java/com/ccs/mint/plugin/SandboxCallTest.java` (JVM) — 12 tests, one per rule and its
negative: second start, third descriptor, send with one descriptor, same-process peer, repeated
response, double arm, deadline left armed, a result after the deadline, progress after the end.

`app/src/androidTest/java/com/ccs/mint/plugin/SandboxProtocolParcelTest.java` (wire) — builds a real
`Parcel` and asserts the parsed request for two descriptors, and the named refusal for three, for
one, for a truncated body, for a surplus field, and for a version mismatch; plus `checkDescriptor`
against a read-write handle, a directory, a closed handle and a size over the cap.

`app/src/androidTest/java/com/ccs/mint/NativePluginSandboxTest.java` (device) — extended, not
replaced: the five existing cases stay, the crash case now also proves the *next* call gets a fresh
PID, the hang case now measures the wait and asserts the worker PID disappears, and a cancellation
case was added that asserts one reason, no timeout, a stopped worker and a clean next call.

### Commands and results

```
$ ./gradlew :app:testDebugUnitTest --offline
BUILD SUCCESSFUL in 3s
# 88 unit tests, 0 failures (whole app/src/test suite)

$ ./gradlew :app:connectedDebugAndroidTest -PmintSandboxTestPlugin=true \
    -Pandroid.testInstrumentationRunnerArguments.class=com.ccs.mint.NativePluginSandboxTest,com.ccs.mint.plugin.SandboxProtocolParcelTest
BUILD SUCCESSFUL in 34s
# device-tests.xml: tests="12" failures="0" errors="0" skipped="0" time="8.873"
```

Per case, from `quality/roadmap/evidence/SEC-05/device-tests.xml`:

```
PASS NativePluginSandboxTest.manifestRequiresNonExportedIsolatedService
PASS NativePluginSandboxTest.theDeadlineBoundsTheWaitAndLeavesNoWorkerBehind
PASS NativePluginSandboxTest.nativeCodeCannotReadPrivateFilesConnectOrEditHostProgram
PASS NativePluginSandboxTest.hostApiRejectsProgramEdits
PASS NativePluginSandboxTest.nativeCrashIsContainedAndTheNextCallGetsAFreshWorker
PASS NativePluginSandboxTest.cancellationEndsTheWaitStopsTheWorkerAndTheNextCallIsClean
PASS SandboxProtocolParcelTest.aSurplusFieldAfterTheCopyIsRefused
PASS SandboxProtocolParcelTest.aDifferentProtocolVersionIsNotParsed
PASS SandboxProtocolParcelTest.aThirdDescriptorIsRefusedByTheDeclaredCount
PASS SandboxProtocolParcelTest.twoDescriptorsParseAndBecomeOneRequest
PASS SandboxProtocolParcelTest.aShortBodyCannotBecomeARequest
PASS SandboxProtocolParcelTest.theWorkerRejectsUnusableOrWritableHandles
```

Device: `google/sdk_gphone64_arm64/emu64a:13/TE1A.240213.009/12342917:userdebug/dev-keys`,
`arm64-v8a`, SDK 33 (`device.txt`).

Host suites still named by the same surface, rebuilt after the runtime wording change:

```
$ ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir build/hosttest \
    -R 'plugin_sdk|architecture_sdk|production_support_matrix|support_matrix_mirror|security_open_contract' \
    --output-on-failure
1/5 production_support_matrix .... Passed
2/5 plugin_sdk ................... Passed
3/5 architecture_sdk ............. Passed
4/5 security_open_contract ....... Passed
5/5 support_matrix_mirror ........ Passed
100% tests passed out of 5

$ python3 tools/mint_verify_support_matrix.py
Support matrix: 48 target tuples, 528 operation cells
$ python3 -m unittest tools.tests.test_mint_verify_support_matrix   # 4 tests, OK
$ python3 tools/mint_roadmap.py verify
ledger: 118 tasks, 10 hard gates, ok
$ python3 -m unittest tools.tests.test_mint_roadmap                 # 38 tests, OK
```

## Mutation checks

Each mutation was applied, the suite run, then the file restored and the suite re-run green.
M1–M8 are JVM-observable; M9–M13 needed the device, and M13 survives (recorded as such).

| # | Mutation | Observed | Survives? |
| --- | --- | --- | --- |
| M1 | `stop()` no longer keeps the first reason | `FAIL theFirstReasonWins_soALateDeathCannotRewriteACancellation` | no |
| M2 | a third descriptor is accepted | `FAIL exactlyTwoDescriptorsFitAndNeverAThird` | no |
| M3 | sending without two descriptors | `FAIL exactlyTwoDescriptorsFitAndNeverAThird` | no |
| M4 | same-process peer accepted | `FAIL thePeerMustBeADifferentUidAndADifferentPid` | no |
| M5 | a repeated response is accepted | `FAIL onlyOneResponseIsAccepted` | no |
| M6 | deadline armed twice | `FAIL theDeadlineIsArmedOnceAndDisarmedWhenTheCallEnds` | no |
| M7 | deadline range widened beyond the documented bound | `FAIL deadlineStaysInsideTheDocumentedBound` | no |
| M8 | ending the call leaves the deadline armed | `FAIL everyTerminalPathDisarmsTheDeadline`, `FAIL theDeadlineIsArmedOnce…`, `FAIL aFiredDeadline…` (3) | no |
| M9 | declared descriptor count ignored | `FAIL aThirdDescriptorIsRefusedByTheDeclaredCount` — reported as the generic command error instead | no |
| M10 | read-only re-check dropped | `FAIL theWorkerRejectsUnusableOrWritableHandles` — "expected IllegalArgumentException … nothing was thrown" | no |
| M11 | client stops filling the descriptor slots | 5 of 6 device cases fail with `Isolated worker unavailable: Isolated worker rejected request` | no |
| M12 | no `killProcess` in `onDestroy` | **6/6 still pass** — destruction of a bound-only isolated service already ends the process; the explicit kill is redundant on this platform | yes, by design |

### A defect the device found that the JVM could not

The first device run of `theDeadlineBoundsTheWaitAndLeavesNoWorkerBehind` failed with `AssertionError:
worker deadline` after 18.5 s: the deadline fired inside `SandboxCall`, which ended the call, but
nothing called the client's teardown — so no unbind, no worker kill, **no callback**, and the caller
waited forever. That is exactly the "deadline is armed but nothing observes it" hole.

Fix: the machine notifies its owner (`afterEnd`) from the transition itself, so the deadline path
cannot end a call silently, and the client's scattered `settle()` calls were removed in favour of
that one hook. `SandboxCallTest` now asserts the notification happens exactly once per terminal path
and not while the call runs, so the JVM suite guards the regression the device exposed.

## Changed files

| File | Change |
| --- | --- |
| `app/src/main/java/com/ccs/mint/plugin/SandboxCall.java` | new: one-use, two-descriptor, one-response, one-deadline state machine with first-reason-wins and a single owner notification |
| `app/src/main/java/com/ccs/mint/plugin/SandboxPluginClient.java` | deadline armed before the bind, handshake moved off the main thread, descriptor slots counted, teardown collapsed onto the machine's notification, `workerUid()`/`workerPid()` |
| `app/src/main/java/com/ccs/mint/plugin/SandboxProtocol.java` | `VERSION` 2 with a declared descriptor count, `readRun` request value, `checkDescriptor` and size caps moved here |
| `app/src/main/java/com/ccs/mint/plugin/SandboxPluginService.java` | consumes the request value, validates before opening, closes both descriptors in `finally` |
| `app/src/test/java/com/ccs/mint/plugin/SandboxCallTest.java` | new JVM suite |
| `app/src/androidTest/java/com/ccs/mint/plugin/SandboxProtocolParcelTest.java` | new wire suite |
| `app/src/androidTest/java/com/ccs/mint/NativePluginSandboxTest.java` | cancellation case, fresh-worker assertions, bounded-deadline measurement |
| `app/src/main/cpp/mint/plugin/plugin_runtime.cpp` | isolated line also says no hard CPU/RAM limit is enforced |
| `docs/production/security-model.md` | guarantees + four explicit non-promises, table row, suite map |
| `docs/production/support-matrix.json` | `native_listing` limits, release observation, suite names |
| `README.md` | descriptor count, cancellation, the no-hard-limit sentence, device status |

## Limits

- **No hard CPU or RAM limit exists, and none is claimed.** The deadline bounds the wait only. Sizes
  are input caps, not allocation caps; the worker may map up to the binary bound and its native code
  may allocate freely; a low-memory kill surfaces as the same reported death. The matrix and the
  security model now say so, in those words, and no test pretends a quota exists.
- **Termination is best effort.** It relies on destroying the bound-only isolated service. A worker
  wedged where destruction cannot preempt it reports as a disconnect; Mint does not measure it or
  reap it itself.
- **A late result is lost.** Finishing after the deadline delivers into nothing; it is announced as a
  disconnect and never merged.
- **Single-use is asserted per instance, not per process.** The `used` CAS in the service has no
  dedicated test, because the client always binds a new unique instance name, so a second `RUN` on
  one instance cannot occur through the client today.
- **Unproven on real hardware.** One arm64 emulator image, one API level. The `x86_64` host ABI, a
  physical reference device, vendor SELinux variants and the J07 journey on a qualified optimized
  artifact remain open. Emulator runs are not device acceptance for the release gate.
- **The emulator fixture is opt-in.** `NativePluginSandboxTest` needs
  `-PmintSandboxTestPlugin=true`; without it the sandbox cases are `Assume`-skipped, not failed.
