# DIFF-02 — annotation transfer: preview, identity binding, conflicts, atomic apply/undo

Outcome: annotation transfer between two Programs is a previewed, identity-bound
transaction. Every row names the confirmed pair that authorizes it and the evidence that
proves it; row classes have separate contracts; ambiguity and occupancy are reported
instead of guessed; apply is one transaction with an undo receipt. Types and patches no
longer "never transfer" — they transfer only under their own proof and never on an
approximate match.

## Per-class contract

| Kind | Proof required | On an approximate pair |
| --- | --- | --- |
| `name` | exact decoded anchor at the function entry, else a manual pair | offered as `kManualCandidate`, applied only when accepted |
| `comment`, `bookmark` | exact decoded instruction anchor; the byte offset inside the instruction is preserved | conflict `kUnprovenIdentity` |
| `prototype` | exact anchor on **both** function entries | conflict `kUnprovenIdentity` |
| `patch` | anchored neighbour instruction **and** byte-identical original file bytes for the patched range on both sides, target mapped/executable/file-backed | conflict `kUnprovenIdentity` |
| `type-library` (project level, address 0) | every confirmed entry exactly corresponded, because the library is bound to no function | conflict `kUnprovenIdentity` |

Rows carry `binding` (`kProvenIdentity` / `kManualCandidate`), `sourceMatch`/`targetMatch`
(the authorizing confirmed pair, `kNoAddress` for the project-level type row) and an
`evidence` string. A row is never explainable without both.

Out of contract and left in `skipped`: `data`, `function` seeds, `source`, `locals`,
`signature-library`, empty values and values over the per-kind limit. Addresses the
analyzer does not own stay `skipped` as before.

## States

- **Preview** — `planAnnotationTransfer` separates `edits` (proven), `candidates`
  (offers), `conflicts`, `skipped` and `ambiguous`. `acceptCandidates` (plan field or the
  parameter) is the only way a candidate becomes an applicable row; `applyAnnotationTransfer`
  refuses a candidate row when the flag is off.
- **Identity binding** — occupied target keeps `existing` + `incoming`; ambiguous mapping
  lists every candidate address; a duplicate destination is its own conflict; an unproved
  address names the class-specific reason.
- **Atomic apply/undo** — apply re-plans, revalidates every row, then edits in one pass; a
  failure at any row undoes the completed rows, reports `rolledBack` and the remaining
  count. Success returns a `TransferReceipt` pinning the post-apply target identity and the
  applied rows. `undoAnnotationTransfer` refuses after a later target edit (identity and
  per-value check), reverts in reverse, redoes what it had reverted if an undo fails, and
  verifies the pre-apply annotation set before returning success.

## Change

`app/src/main/cpp/mint/version/version_tracking.h`, `.cpp` — `TransferBinding`,
`TransferConflictKind`, `TransferConflict`, `AmbiguousTransfer`, `acceptCandidates`,
`TransferReceipt`, `TransferResult.receipt`, `transferReceiptText`,
`undoAnnotationTransfer`; per-class contract in the header comment.

`app/src/main/cpp/mint/version/binary_diff.cpp` — `binaryDiffText` states the
offer-vs-proof rule; one debug print removed.

`app/src/main/cpp/mint/power_session.cpp`, `app/src/main/cpp/mint/session.h` —
`comparisonCommand(..., bool acceptCandidates=false)` sets the flag on the plan, so
`compare-preview` shows the offers and `compare-apply` takes them only when asked; apply
now also reports a rollback.

`app/hosttest/headless_main.cpp` — `--accept-candidates` option, help text, threaded into
the command dispatcher and script path.

`app/src/main/cpp/jni/mint_session_jni.cpp` — the `compare` power operation maps
`apply-candidates` to `apply` with acceptance, so `MintSession.comparison("apply-candidates",
…)` reaches the same contract without a Java change; plain `apply` keeps proven rows only.

Docs: `README.md`, `docs/user/headless-and-sdk.md`, `docs/user/changelog.md` corrected —
patches/types/type libraries do transfer under proof, and only under proof.

## Verification

All suites below are the existing diff/comparison and recovery harnesses, not a parallel
one. Build: `build/diff02`, `CMAKE_BUILD_TYPE=Debug`, `MINT_HOST_SANITIZE=ON` (ASan+UBSan).

New `transferContract` in `app/hosttest/version_tracking_main.cpp` (+ the upgraded
assertions in `tests()`): approximate pair offers the name while the type and the patch on
the same match are conflicts; accepted candidate becomes applicable; candidate row without
acceptance refused; proven pair applies name/comment/prototype/type library with per-row
binding and evidence; occupied target keeps both values; unowned address is an unproven
conflict; undo restores exactly the pre-apply set; undo refused after a later user edit;
injected mid-apply failure rolls back to exactly the pre-apply set, target stays analyzed,
retry then undo both succeed; proven patch transfer with the byte-equality proof and the
effective instruction checked; ambiguous duplicate pair lists both targets; empty preview on
no match.

New coverage in `app/hosttest/platform_extensions_main.cpp` (facade) and
`app/hosttest/headless_test.cmake` (CLI): a preview renders the candidate, `apply` without
the flag moves nothing, `apply` with the flag moves only the name, and the comparison
Program stays independent.

Commands (all exit 0):

- `cmake --build build/diff02 --target mint_version_tracking_test mint_platform_extensions_test mint_program_recovery_test mint_headless -j8`
- `./build/diff02/mint_version_tracking_test` → `version tracking: 511 checks passed`
  (`version_tracking.log`)
- `./build/diff02/mint_platform_extensions_test` → `Platform extensions: 91 checks passed`
  (`platform_extensions.log`)
- `./build/diff02/mint_program_recovery_test` → recovered across ENOSPC, failed
  edit/undo/redo, SIGKILL, corrupt/partial cache and randomized sequences
  (`program_recovery.log`)
- `cmake -DTOOL=… -DINPUT=…/libmintdemo.so -DSCRIPT=…/codebrowser.mint -DTEMP_ROOT=… -P app/hosttest/headless_test.cmake`
  → headless script/reopen/JSON/export and comparison acceptance passed (`headless.log`)
- `JAVA_HOME=$(/usr/libexec/java_home -v 17) cmake -S app/hosttest -B build/jni2 && cmake --build build/jni2 --target mintcore -j8`
  → `Built target mintcore`, so the JNI wrapper change compiles

## Limits

- A comment or prototype on an approximate pair is a conflict, never a candidate: only the
  name is display metadata weak enough to survive a manual decision.
- The type-library proof is whole-plan: one approximate pair anywhere blocks it, even when
  the library is unrelated to that pair.
- A patch needs both binaries to hold the same original bytes at the patched range; a
  patch over a relocated or resized instruction is a conflict.
- `compare-open` never attaches a comparison project, so a headless `compare-apply` result
  is checked in-process; persistence is covered by `platform_extensions`. Importing an
  independent target Program with a project stays Android-only.
- The JNI operation name is the only UI-level toggle; the Android screens still have to
  call `apply-candidates` explicitly, and no instrumentation run covers it yet.
- `undoAnnotationTransfer` refuses rather than merges when the target moved on; it is not a
  history browser and does not survive a reopen between apply and undo.
