# STATE-08 — corrupted derived cache is discarded without losing user state

Task: `STATE-08` (P0, phase B): "Пошкоджений derived cache можна викинути без втрати user
state. Recovery доступний у UI; повторний full analysis не застосовує stale proof annotations."

Owner: `roadmap_b_state_08`. No `close`/`sync` was run.

## What changed

Product:

- `app/src/main/cpp/mint/session.h` — `Session::discardDerivedCache()` declaration with its
  contract (derived file only, `ENOENT` tolerated).
- `app/src/main/cpp/mint/analysis_session.cpp` — implementation: `unlink` of
  `<project>.analysis` only, diagnostic written to `analysisStatusText()`, `kUnsupported`
  without a native Program, no overlay/revision/analysis movement.
- `app/hosttest/headless_main.cpp` — `discard-cache` command plus usage line.
- `app/src/main/cpp/jni/mint_session_jni.cpp`, `app/src/main/java/com/ccs/mint/core/MintSession.java`
  — `nativeDiscardDerivedCache` / `discardDerivedCache()`.
- `app/src/main/java/com/ccs/mint/ui/{ProjectActions,WorkspaceActivity}.java`,
  `app/src/main/res/values{,-uk}/workspace_strings.xml` — tools-sheet action 27 with a confirm
  dialog, English and Ukrainian text.

Tests and docs:

- `app/hosttest/program_cache_main.cpp` — `cacheRecovery()` and `staleProofFacts()`, both
  registered for AArch64 and x86-64.
- `app/hosttest/headless_test.cmake` — end-to-end discard/rebuild/kept-state section.
- `docs/production/state-transactions.md` §3 — discard semantics, why it is safe, user path,
  limits.

## Detection is proven by removing it

Each mutation was applied alone, built, run, then reverted. The suites fail exactly where the
detection is used, and pass again afterwards.

### 1. Payload checksum check removed (`analysis_cache.cpp`)

```
$ ./build/prod-003/mint_program_cache_test
FAIL: a damaged snapshot rebuilds (mode=restored functions=0 reason=validated source/model/version snapshot
FAIL: a damaged snapshot rebuilds (mode=restored functions=0 reason=validated source/model/version snapshot
Program cache contracts: 2426 checks, 2 failures
exit=1
```

The damaged payload is accepted as `mode=restored`, so the rebuild never happens. Full log:
`quality/roadmap/evidence/STATE-08-mutation/run-checksum.log`.

### 2. Dependency identity check removed (`analysis_cache.cpp`)

```
$ ./build/prod-003/mint_program_cache_test
FAIL: wrong dependency identity is rejected
FAIL: wrong dependency identity cannot publish partial decoded state
FAIL: a changed identity rebuilds (mode=restored functions=0 reason=validated source/model/version snapshot
FAIL: a changed identity rebuilds (mode=restored functions=0 reason=validated source/model/version snapshot
FAIL: model-mismatched cache is not restored (mode=restored functions=0 reason=validated source/model/version snapshot
FAIL: model-mismatched cache is not restored (mode=restored functions=0 reason=validated source/model/version snapshot
Program cache contracts: 620 checks, 6 failures
exit=1
```

Full log: `quality/roadmap/evidence/STATE-08-mutation/run-identity.log`. Both the engine segment
and the input segment of the key are exercised by the new test, so neither dimension alone
carries it.

### 3. `unlink` in `discardDerivedCache` disabled (`analysis_session.cpp`)

```
$ ./build/prod-003/mint_program_cache_test
FAIL: a discarded cache leaves no file behind
FAIL: a discarded cache leaves no file behind
Program cache contracts: 2468 checks, 2 failures
exit=1
```

Full log: `quality/roadmap/evidence/STATE-08-mutation/run-unlink.log`.

Reverted tree: `run-restored.log` → `Program cache contracts: 2538 checks, 0 failures`, exit 0.

## What the tests actually assert

`cacheRecovery` (both ISAs) — discard keeps the input bytes, the name, the comment and the
pointer data; the analysis of the unchanged revision stays usable (`analyzed()`); the reason is in
`analysisStatusText()` and in `allWarnings()`; the second discard is a no-op that still reaches
the status *and* the log; the next open is `mode=full` with `analysis cache not found`, equals the
discarded snapshot and an independent cacheless analysis, still carries the user state, and
republishes a usable cache that a later open restores; a projectless session refuses with
`kUnsupported`.

`staleProofFacts` (both ISAs) — the stored dependency key is read back from the payload, the same
snapshot is re-published with two facts only the old cache could carry (an invented self call edge
in `callees`, which restore validates only as a superset, and an injected proof warning that
restore copies verbatim). Positive control: an intact snapshot applies both. Three negatives —
damaged payload, foreign engine identity, foreign input identity — must each report the reason,
run full discovery, drop both facts, match the pre-injection snapshot, and equal the fresh oracle.
A final reopen proves the honest cache still restores.

Surfaces used for the rebuilt-result comparison, not counts: instruction decode with rendered text,
function membership, CFG text, IR text, ABI/prototype text, decompiled pseudo-C, switch cases, tail
calls, callees, callers, references, type library — via
`mint::testing::analysisSnapshot`/`matchesFreshAnalysis`.

## Headless recovery path

`app/hosttest/headless_test.cmake` now discards twice from a script, then requires in a second
process that the cache is gone (`analysis cache not found`, `mode=full`), that the user name is
still in the persisted project, and that the project file is byte-identical before and after.

```
$ ctest --test-dir build/prod-003 -R '^headless_script$' --output-on-failure
1/1 Test #110: headless_script ..................   Passed    2.91 sec
100% tests passed out of 1
```

Composition finding while debugging that block — `app/hosttest/headless_main.cpp` dispatches
exactly one command per invocation: the whole argv tail is joined into one line, and an operation
that does not consume its remainder silently drops it. So `discard-cache` composes the same way
`reanalyze` does, and a chain has to be a `--script`, one command per line, which is the
documented DSL. Evidence: `quality/roadmap/evidence/STATE-08-composition.txt` — the argv form
prints only the `functions` listing, the script form runs both discards, `summary` and `search`.

The earlier failure of the new cmake block was harness, not product: the block was placed inside a
pre-existing `if(NOT result EQUAL 0)` that closes late in the file, so it never ran and the
assertion text came from the wrong process. It is now appended after every earlier check.

## Suite runs

```
$ ctest --test-dir build/prod-003 -R '^headless_script$' --output-on-failure
100% tests passed out of 1

$ ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir build/prod-003 --label-regex '^prod003$' --no-tests=error --output-on-failure --parallel 4
100% tests passed out of 15
```

Sanitizers were on for the labelled suite (the configuration is `-DMINT_HOST_SANITIZE=ON`); no
sanitizer report came from the new code.

## Unrelated failure seen and classified

`app/hosttest/run.sh jni` reports `FAIL every write map built without error — first failure:
analysis failed: bad-format: ssa boundary: phi 3 has an unset argument`. It is not from this task:
no `ssa/` file is in this change, and the uncommitted diff by another worker in
`app/src/main/cpp/mint/ssa/ssa_function.cpp` adds exception edges to the predecessor list inside
`SsaFunction::verify()` while the phi arguments are not filled for those edges, so `verify()` now
reports a phi arity gap that the SSA build never created. Classified as an in-flight regression in
another worker's SSA change, not reproduced as a cache defect and not touched here.

## Limits

- The discard removes one file and does not sweep `<project>.analysis.tmp.XXXXXX` siblings; those
  remain reported by `recoveryText()`.
- The damaged-payload and foreign-identity negatives publish the cache by hand with a valid
  checksum, so they prove detection, not an interrupted write. Death during the cache write is
  STATE-03.
- The UI action and the JNI symbol were built but not exercised on a device:
  `_Java_com_ccs_mint_core_MintSession_nativeDiscardDerivedCache` is exported from
  `build/hostjni/libmintcore.dylib`, `MintSession.java` compiles, but
  `WorkspaceActivity.java` is not compiled on the host at all, and nothing ran on a device. The
  headless command and the session API are the exercised paths.
- `argv` composes one command per invocation for every operation, not only `discard-cache`; that
  limitation was found here and left as it is rather than widened into this task.
