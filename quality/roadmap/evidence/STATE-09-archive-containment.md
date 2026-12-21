# STATE-09 — import/archive/export containment

Task: import, archive and export must not overwrite a foreign project or source
binary; path traversal, duplicate ZIP entries, decompression bounds, identity and
an unselected Mach-O slice are checked.

Scope: `app/src/main/java/com/ccs/mint/ui/ProjectArchive.java` (restore),
`app/src/test/java/com/ccs/mint/ui/ProjectArchiveTest.java`,
`app/hosttest/jni/ArchiveJniProbe.java`, `app/hosttest/program_recovery_main.cpp`
(export only), `docs/production/state-transactions.md` §5–§6. No Android runtime,
no device data, no executed analyzed binary.

## Policy chosen (not inferred later)

| Question | Decision |
| --- | --- |
| Entry names | accepted **verbatim**, never normalised; the five Mint names or refusal |
| `../`, absolute, `sub/`, `..\`, `./`, `.`, `..`, `sub/` | all refused, each classified |
| duplicate entry names | refused, never last-one-wins |
| declared size above the limit | refused before the first inflated byte |
| inflated bytes above the limit | refused (read stops) |
| inflated total ≠ declared total | refused |
| truncated entry / truncated archive | refused (`EOFException`, `invalid entry size`, `Incomplete project archive`) |
| identity mismatch | refused by the native validator (`different binary or raw configuration`) |
| selected slice absent from the container | refused by the loader, no fallback |
| existing foreign export target | refused before the copy, left byte-identical |

## Mutation table (all guards that exist were removed one at a time)

Archive side, `ProjectArchive.java`, suite `ProjectArchiveTest`:

| Mutation | Result |
| --- | --- |
| baseline (no mutation) | **31 tests, 0 failures** |
| M1 plain-name rule removed | **red** — `traversalAndNonPlainEntryNamesRejected`, `unchangedFileListMeansNothingOutsideTheDestination`; `../escape` degrades to "Unexpected project archive entry" |
| M2 containment check removed (alone) | **still green** — the name rule already refuses every form, so this is honest layering, not a second test |
| M1 + M2 removed | **red** — same two tests, now failing on the neighbour map (M1 alone fails on the map too, because the containment check refuses before writing) |
| M3 duplicate check removed | **red** — `duplicateEntryRejectedInsteadOfLastOneWinning` (the second copy, which the manifest hashes, would be published) |
| M4 declared ceiling removed | **red** — `declaredSizeAboveTheLimitRefusedBeforeInflating` |
| M5 streaming ceiling removed | **red** — `decompressionBombStopsAtTheInflatedLimit` |

Honest classification, one outcome: **the containment check on its own is not
proven sufficient by a test.** It stays green when removed because the exact-name
rule refuses every form it would catch. It is kept as the layer that survives a
future widening of the name policy, and it is proven only in combination (M1+M2).
A related measurement worth recording: with *both* removed, no stray file is left
behind either, because the owned-stage cleanup deletes the staged names again
(`Files.deleteIfExists(stage.resolve(name))` with the un-normalised name). What
actually proves containment is therefore the neighbour map — a SHA-256 map of the
whole destination tree compared before and after — and the message assertion only
names the cause.

Export side, `program_session.cpp`, suite `program_recovery`:

| Mutation | Result |
| --- | --- |
| M-E1 publish under the bare file name (path directories dropped) | **red** — `read exported.bin` (every export lands in the working directory) |
| M-E2 pre-copy existence check removed, only `link(2)` refuses | **red** — `export transaction: publish export: File exists` instead of the containment refusal; the foreign file still survives |

Identity / slice, `analysis/program.cpp`, probe `ArchiveJniProbe`:

| Mutation | Result |
| --- | --- |
| recorded source identity comparison disabled (`if (!inserted && false)`) | **red** — `archive accepted: different binary or raw configuration` on the first identity negative |

## Runs

Restored tree confirmed by the orchestrator before this continuation
(`ProjectArchiveTest`: 31 tests, 0 failures). After every mutation above the
original file was put back from its backup and the suite re-run.

```
$ ./gradlew :app:testDebugUnitTest --tests 'com.ccs.mint.ui.ProjectArchiveTest'
BUILD SUCCESSFUL; tests="31" failures="0"
```

```
$ ./app/hosttest/run.sh archive
...
archive JNI contracts: 115 checks passed
```

```
$ ctest -R 'program_(recovery|platform|cache)'      (in build/hosttest)
100% tests passed, 0 tests failed out of 3
```

## What each negative actually asserts

- every archive refusal compares a neighbour map of the storage root **and** the
  parent of the stage, so "nothing outside the destination" is checked rather
  than assumed;
- `unchangedFileListMeansNothingOutsideTheDestination` compares the whole
  fixture directory;
- the slice negatives assert the validator's own `arch=` line, so the "other"
  slice provably was the one parsed before the program was rejected — an accepted
  restore with the wrong slice would pass a weaker test;
- the absent-slice case asserts no session was opened at all;
- the export cases compare the whole fixture tree before and after and require
  the foreign file to be byte-identical.

## Limits

- The archive cases are unit-level; they do not fuzz the ZIP container (SEC-02 owns
  that) and do not use a compressed bomb larger than 1 MiB.
- `app/build` reports are git-ignored; the run of record is the reproduction alone.
- The Android UI path is compile-checked only; no device run for this task.
- `imageSummary()` is the arch oracle, a text line rather than a typed getter.
- The thin Mach-O fixture is hand-built for the loader's parser shape; a compiler
  produced universal binary is not used.
