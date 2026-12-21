# STATE-01 — transaction boundaries for edits, Program serialization, derived cache

Owner: roadmap_b_state_01.

## Boundary that was missing

`Session::editAnnotation` validated a tentative revision, committed it with
`Program::edit` (which fsyncs and renames the project file), and only then ran
the derived publication: new patch image, rediscovery, reference rebuild, cache
republication. A failure in that second half returned an error while the
annotation stayed committed: the persisted file described the new revision, the
analyzer still held the previous one, and `analyzed_` was false with the new
image already installed. That is the mixture of revisions the task forbids.
`Session::undoEdit` had the same shape.

## Fix

- `Program::Checkpoint` / `checkpoint()` / `restore()` capture the overlay, its
  types, the undo/redo stacks and the revision, and restore them through the same
  validated atomic write as an edit. Reference groups survive a
  metadata-only rollback and are dropped for code/data/type rollbacks.
- `Session::editAnnotation` and `Session::undoEdit` take a checkpoint before the
  commit and run `refreshAfterCommit`; when publication fails,
  `Session::rollbackEdit` restores the overlay on disk and in memory, rebuilds
  the image and the signature library from it, recomputes the previous analysis
  (cache restore disabled, because the cache may belong to the abandoned
  revision) and returns the original cause, with the code preserved, plus
  `edit rolled back, previous revision preserved`. If recomputation also fails
  the session reports `analysisMode=unavailable` instead of presenting stale
  views.
- History is part of the checkpoint: a rolled-back edit leaves no undo entry for
  a revision the user never saw, and a rolled-back undo keeps its redo.
- Documentation: `docs/production/state-transactions.md`, plus the contract on
  `Session::editAnnotation`, `Program::Checkpoint`, `Program::restore` and
  `Program::save`.

## Verification

Host injection point: `app/hosttest/shim/session_edit_test_hook.h`, enabled by
`MINT_HOST_TEST_SESSION_EDIT` on `program_session.cpp` only (the Android build
compiles the same source without it).

`app/hosttest/program_recovery_main.cpp` adds:

- `injectedPublicationFailure` — failed publication of a structural edit, a
  metadata edit, an undo and a redo. Asserts previous project bytes, source
  bytes, annotations, revision, analysis and history survive; that the persisted
  file equals the live overlay (decoded with an independent `Program`); that a
  reopen lands on the previous analysis; and that retrying the operation then
  succeeds.
- `partialCachePublication` — truncated payload, checksum damage, a leftover
  `.analysis.tmp.XXXXXX`, and a complete but previous-revision cache. Each must
  be refused with its own diagnostic, must leave the analysis equal to the
  committed revision and the overlay untouched, and the cache must be
  republished for the restored revision.
- `randomEditSequence` — 40 deterministic randomized edit/undo/redo steps with
  random injected faults (publication, short write, rename). Every step must end
  at exactly one revision; every accepted revision is compared against an
  independent cacheless full analysis; every eighth step reopens and compares
  with the live revision and with a clean analysis.

Commands (repository root):

```sh
cmake -S app/hosttest -B build/state01 -DCMAKE_BUILD_TYPE=Debug -DMINT_HOST_SANITIZE=ON -DMINT_HOST_CORPUS=OFF
cmake --build build/state01 --target mint_state_tests -j8
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/state01/mint_program_recovery_test
ctest --test-dir build/state01 --label-regex '^prod003$' --output-on-failure
```

Results: recovery test exit 0 (`quality/runs/state01/program_recovery.log`),
prod003 11/11 passed (`quality/runs/state01/prod003.log`). Removing the two
`rollbackEdit` calls makes the suite fail at the first injected case, so the test
is a real pair and not decoration.

## Limits

- Only host tests can inject the publication failure; there is no synthetic
  switch in production builds.
- Process death is proven at the project-file boundaries and for a corrupt cache
  only. Death inside the post-commit analysis is covered by the rollback path,
  not by a killed child.
- Device lifecycle (background/rotation/low-memory) remains STATE-03.
- The derived cache is still written by the reopen path only for
  non-plugin architectures, unchanged by this task.
