# STATE-05 — atomic undo for related edits, documented history

Owner `roadmap_b_state_05`. Roadmap §7 STATE-05:

> Undo/redo is atomic for related edits. Document what is session-only and which
> history limits exist. Persistent undo is not required, but the user must not
> expect it after a reopen through a wrong UI.

No `close`/`sync` was run; the orchestrator owns closure.

## What changed

| File | Change |
| --- | --- |
| `app/src/main/cpp/mint/analysis/program.h` | A history step is a *set* of records (`Record`), not one key. Added `Edit`, `kHistoryDepth = 64`, `kMaxBatchRecords = 64`, `undoDepth()`, `redoDepth()`, `editMany()`. `edit()` delegates to `editMany()`. |
| `app/src/main/cpp/mint/analysis/program.cpp` | `editMany` validates every record against the tentative state (a repeated key keeps its first `before` and last `after`), validates and writes the whole set once, pushes exactly one entry, drops the oldest entry at the cap, clears redo, invalidates references once. `replay` applies the whole set under one validate+save, in reverse when undoing. No-op records are dropped, so an accepted no-op bumps neither revision nor history. |
| `app/src/main/cpp/mint/session.h`, `program_session.cpp` | `EditRequest`, `editAnnotations(vector)`, `editBatchText(spec)`, `undoDepth()`, `redoDepth()`; the per-kind checks of `editAnnotation` are factored into `validateAnnotation(...)` so record *two* is validated against the tentative overlay before anything commits. One trial image is prepared for the whole batch; a failed publication goes through the existing `rollbackEdit`, whose checkpoint restores both stacks. `recoveryText()` now names the depth. |
| `app/src/main/cpp/jni/mint_session_jni.cpp`, `app/src/main/java/com/ccs/mint/core/MintSession.java` | `nativeEditBatch`/`editBatch(String)`, `nativeHistoryDepth`/`undoDepth()`,`redoDepth()`. |
| `app/hosttest/headless_main.cpp` | `edit-batch` command (usage line included). |
| `app/src/main/java/com/ccs/mint/ui/WorkspaceActivity.java`, `values/`+`values-uk/workspace_strings.xml` | Undo/redo check the depth first and, when it is empty, explain that history is session-only instead of showing `not-found: nothing to undo`. |
| `app/hosttest/program_recovery_main.cpp`, `app/hosttest/CMakeLists.txt` | New cases (below); the test now takes the `mint_headless` binary as `argv[1]`, timeout 30 → 90 s. |
| `app/hosttest/jni/PlatformJniProbe.java` | New `batchHistoryWorkflow`. |
| `app/hosttest/shim/session_edit_test_hook.h` | Documents the `edit-batch` injection stage. |
| `docs/production/state-transactions.md` | New §9: atomicity rule, depth limit and what dropping means, session-only statement, the 64-record spec bound, limits (unsynchronised reads, no Lua exposure, repeated record not collapsed). |

Product-only follow-up found on the way and fixed here: `invalidation.cpp` used a
zero-length array (`constexpr const char* kUnknownKinds[] = {}`) that no libc++
`std::size` overload accepts, so the shared engine did not compile. STATE-06 owns
that file and has taken it over.

## What the guard is

- One **commit point** per batch: `Program::editMany` validates and saves once, so
  no record can be persisted without its siblings.
- One **history entry** per batch: the record set is one `Change`; `undo()` moves
  it whole to the redo stack, so a partial replay cannot consume it.
- **Refusal before commit**: `Session::editAnnotations` validates each record
  against the tentative overlay first. A failing second record returns before the
  checkpoint even exists, so state, file, undo depth and redo depth are untouched.
- **Rollback after commit**: an injected publication failure restores the
  checkpoint, including both stacks.
- **Depth**: 64 steps, oldest dropped. The state the dropped step produced stays
  reachable; the dropped transition is not, and neither redo nor a later undo can
  bring it back.

## Commands and results

Configure and build (ASan + UBSan):

```sh
cmake -S app/hosttest -B build/state05 -DCMAKE_BUILD_TYPE=Debug -DMINT_HOST_SANITIZE=ON
cmake --build build/state05 --target mint_program_recovery_test mint_headless \
    mint_program_platform_test mint_program_cache_test -j8
```

Result: clean build, no warnings from the changed files.

Recovery suite, which is where the new cases live:

```sh
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ./build/state05/mint_program_recovery_test ./build/state05/mint_headless
```

Result (full):

```
randomized edit sequence: 24 accepted, 16 rejected, 15 injected faults
Program recovery passed: ENOSPC write/sync/rename, failed edit/undo/redo, legacy migration,
rejected binding without writes, SIGKILL at publication, corrupt and unwritable cache,
failed derived publication, partial cache publication, randomized edit/undo/redo/reopen,
atomic batch undo/redo, second-record refusal, batch rollback, history depth cap,
session-only history, headless batch parity, export write/sync/publish/denied/two deaths,
import read/write/permission/publication and two deaths, recovery note for own and
neighbouring temporaries
```

The suite is green, including `importFaults`. It was red for part of this task on
an unrelated hole — a cache `mode=restored` reopen kept the rolled-back revision's
cached IR (`x0 = copy 9:8` vs `11:8`) because `reanalyze()` did not invalidate
rendered artifacts. STATE-06 owns that and landed it during the task; the last
three runs above are green with it.

Subsystem ctest:

```sh
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir build/state05 -R 'program_recovery|program_platform|program_cache' --output-on-failure
```

```
1/3 Test  #8: program_platform .................   Passed    0.54 sec
2/3 Test  #9: program_cache ....................   Passed    3.42 sec
3/3 Test #10: program_recovery .................   Passed    2.37 sec
100% tests passed out of 3
```

JNI (real JVM + native engine), which includes the new `batchHistoryWorkflow`:

```sh
./app/hosttest/run.sh jni
```

```
platform JNI contracts: 266 checks, 0 failures
```

Android Java/UI compile check:

```sh
./gradlew --offline :app:compileDebugJavaWithJavac -q
```

Result: exit 0, only `deprecated API` notes. The new strings and the depth-checked
undo action compile.

## Mutation checks

Each mutation was applied, rebuilt, run, and reverted. Each one fails a named
assertion, so the tests are not asserting the implementation back to itself.

| Mutation | Observed failure |
| --- | --- |
| `undo_.push_back(change)` twice when the batch has more than one record | `Program recovery: a two-record batch costs exactly one undo step: 3` (baseline 1 + 2) |
| let a failing record through instead of refusing the batch (`if (!status.ok() && edit.kind == "patch") { }`) | `Program recovery: an invalid second record refuses the batch: bad-format: overlapping persisted patches` — the batch is now committed and only `Program::validate` catches it during the save, proving the record-level check is the early refusal |
| `kHistoryDepth = 4096` (cap removed) | `Program recovery: the documented history depth stays 64` |

The third mutation first passed silently because every depth assertion is written
through `Program::kHistoryDepth`, so a raised constant stayed self-consistent. The
literal `require(Program::kHistoryDepth == 64)` was added for that reason and does
catch it.

## Real headless transcript

```sh
printf 'edit-batch 0x1000 function code; 0x1000 patch 60 01 80 d2\nundo\nredo\nrecovery\n' > s.mint
./build/state05/mint_headless src.bin --raw aarch64 0x1000 0x1000 --project p.mint --script s.mint
```

```
recovery: no unfinished save or cache write; undo/redo history is session-only and is not
restored (at most 64 steps are kept)
--- persisted records:
sourceraw:arm64:1000:1000:642e502da911a65b
functioncode
patch60 01 80 d2
```

The batch, its undo and its redo are one line each; the project ends on the
reapplied pair, and the recovery line states the policy and the depth.

## Sanitizer classification

The engine test first aborted under ASan twice — `stack-buffer-overflow` in
`Session::beginOpen()` from `headless_main.cpp`, then `SEGV` in
`std::map::clear` from `program_recovery_main.cpp`. Both are a **harness/build**
artefact, not product: object files compiled against an older `session.h` while
another task added fields to `Session`, so the stack-allocated `Session` and the
member offsets disagreed. Touching the two translation units and rebuilding fixed
both; no product change was needed.

## Limits

- `undoDepth()`/`redoDepth()` are plain live reads without a lock. The UI reads
  them on the serial worker beside the undo they guard; an off-thread reader races
  with an in-flight edit instead of blocking.
- `edit-batch` is not exposed to Lua.
- A record repeated inside one batch is not collapsed: it keeps the first `before`
  and the last `after`, so it is still one step and cannot be undone halfway, but
  it is one entry rather than two.
- A batch carries at most 64 records / 64 KiB of spec. Larger composites must be
  split by the caller, which loses the atomicity across the split.
- Undo remains session-only by design; persistent undo is out of scope.
- Device lifecycle for the dialog wording (rotation while the sheet is open) is
  compile-checked only, as elsewhere in this document.
