# STATE-06 — one dependency/invalidation contract

Task: a single declarative contract for code/table patches, boundaries, type and
prototype changes, library imports and options, so an old IR, SSA, summary,
reference index, CFG, case table, type binding or pseudo-C can never be read as
current.

Build tree used: `build/hosttest` (STATE-05 works in `build/state05`; both compile
the same sources).

## The contract

Code: `app/src/main/cpp/mint/analysis/invalidation.{h,cpp}`. Artifacts:
`discovery`, `ir`, `ssa`, `references`, `pseudo-c`, `cfg`, `case-tables`,
`summaries`, `type-bindings`. Extent: `none` / `function` / `program`.

Verbatim `mint_headless derived-status` table output:

```
bookmark
  listing decoration only; no derived view reads it
comment 	 pseudo-c=program
  function pseudo-C header carries the comment
name 	 pseudo-c=program summaries=program
  symbol text appears in pseudo-C call sites and the prototype list
local-binding 	 pseudo-c=function
  a local name/type renders in one function body only
prototype 	 pseudo-c=program summaries=program type-bindings=program
  ABI contract: summaries, prototype list and typed body, no re-decode
code-patch 	 discovery=function ir=function ssa=function references=program pseudo-c=program cfg=function case-tables=function summaries=program type-bindings=program
  local decode/lift/CFG when incremental; program-wide xrefs, pseudo-C and ABI facts
table-patch 	 discovery=program ir=program ssa=program references=program pseudo-c=program cfg=program case-tables=program summaries=program type-bindings=program
  reclassifies a range; boundaries, xrefs and callers all move
boundary 	 discovery=program ir=program ssa=program references=program pseudo-c=program cfg=program case-tables=program summaries=program type-bindings=program
  function seeds move the discovered extent of the program
type-change 	 discovery=program ir=program ssa=program references=program pseudo-c=program cfg=program case-tables=program summaries=program type-bindings=program
  type model feeds data sizes, ABI storage and typed rendering
library-import 	 pseudo-c=program summaries=program type-bindings=program
  imported signature/type library changes every prototype it covers
option-change 	 discovery=program ir=program ssa=program references=program pseudo-c=program cfg=program case-tables=program summaries=program type-bindings=program
  an analysis option can move roots, sweep and budgets
source-change 	 pseudo-c=program
  the source path is rendered above the pseudo-C
unknown 	 discovery=program ir=program ssa=program references=program pseudo-c=program cfg=program case-tables=program summaries=program type-bindings=program
  unrecognised kind: assume everything, never kNone
```

Conservative default: an unrecognised kind is a whole-program rebuild, and a
change whose owner cannot be resolved falls back to the whole artifact. The
opposite direction is deliberate: `bookmark` reaches nothing, because a spurious
rebuild is a cost, not a safety net.

Only `code-patch` may keep reference dependency groups; every other invalidating
class replaces the reference index.

## Row removal — the named check that fails

`invalidation::ScopedDrop` removes one row in-process; the case for that row must
then fail. Real output (`mint_invalidation_test`):

```
dropped code-patch -> ir must be stale but is current;pseudo-c must be stale but is current;cfg must be stale but is current;discovery rebuild expected, got metadata only;ir text did not change;pseudo-c text did not change;cfg text did not change;discovery text did not change;
dropped type-change -> ir must be stale but is current;pseudo-c must be stale but is current;cfg must be stale but is current;discovery rebuild expected, got metadata only;
dropped prototype -> pseudo-c must be stale but is current;pseudo-c text did not change;summaries text did not change;
```

Without the drop the same cases pass: `296 invalidation contract checks passed`.

## Reviewer fix and its repro

Two `program_cache` failures were real contract holes and were fixed by the
reviewer in this same tree:

1. `Session::invalidateArtifacts` named only the *first* owner of a changed
   address. It now names every owner (instruction map, exact seed, every range
   match, sorted and deduped): a shared-tail address belonged to two functions
   and the second was left stale.
2. The rendered-artifact caches are keyed by `(address, owner)` in a `std::map`,
   so a boundary edit that re-owns an address cannot serve the old owner's text.

Repro before/after, both run in `build/hosttest`:

```
# fix 1 reverted (functions.resize(before+1)):
invalidation: the second owner is re-rendered, not served from cache
# fix 1 restored:
296 invalidation contract checks passed

# keying reverted to address-only:
FAIL: control-flow fallback vs full — listing/IR/decompiler views
line 54, column 7
  current: sub_1040  (2 machine insns -> 2 ir ops)
  full:    sub_1020  (3 machine insns -> 3 ir ops)
line 63, column 7
  current: sub_1040  (2 machine insns -> 5 ir ops)
  full:    sub_1020  (3 machine insns -> 6 ir ops)
Program cache contracts: 2472 checks, 2 failures
# keying restored:
Program cache contracts: 2538 checks, 0 failures
```

The invalidation suite covers both shapes:

- `sharedTail()` — function A calls B, B branches back into A's middle and both
  paths continue through the same tail, so one address is in two instruction
  sets. The case asserts both owners contain the address, both bodies are
  re-rendered and both carry the patched constant. It fails with the first-owner
  trim (above), so it pins fix 1.
- `boundaryMovesOwnership()` — a boundary edit re-owns an address; the rendering
  must be the new owner's own body and the old owner must no longer cover it.
  This one passes with address-only keys as well, because a boundary is a
  program-extent row that drops the whole cache; it pins the user-visible
  behaviour, while `program_cache` above pins the keying.

Rendered-artifact staleness is also proven for the import path, the case the fix
exists for: `program_recovery_main.cpp` retries a rolled-back import and requires
the IR of the retried revision to carry the imported constant (`11:8`, not the
abandoned `9:8`). Reverted fix output from the same tree:

```
Program recovery: the retried import publishes the imported analysis: line 34, column 15
  current:     x0 = copy 9:8
  full:        x0 = copy 11:8
```

## Headless: the stale read a user would get

`mint_headless` on a two-function raw AArch64 fixture, one process per run:
`decompile`, `ir`, patch the `bl` into a `b`, `decompile`, `ir`, `derived-status`.

Enabled: the second rendering differs from the first, and the status names the
row per artifact —

```
revision=2
renders ir=1 pseudo-c=1 cfg=0
discovery current built@2
ir STALE by code-patch at revision 2 built@1
ssa current built@2
references current built@2
pseudo-c STALE by code-patch at revision 2 built@1
cfg STALE by code-patch at revision 2 built@0
case-tables current built@2
summaries current built@2
type-bindings current built@2
```

Disabled (`MINT_DISABLE_INVALIDATION=1`): the pre-patch text is printed again,
byte for byte, and the status says the table is off —

```
revision=2 invalidation=disabled
renders ir=1 pseudo-c=1 cfg=0
discovery current built@1
ir current built@1
ssa current built@1
cfg STALE by import at revision 1 built@0
```

`renders` counts real rebuilds, so `1` after two reads proves the stale entry was
served rather than recomputed. `cfg STALE by import` is the attach entry point,
which is not table-driven, so a disabled run may still show it.

`invalidation_headless_test.py` automates exactly this: `disabled == before +
before` byte for byte, `enabled` differs after the patch, `pseudo-c STALE by
code-patch` and `ir STALE by code-patch` only in the enabled run.

## Commands and results (real)

```
cmake --build build/hosttest -j8                       # green
./build/hosttest/mint_invalidation_test                 # 296 checks passed
python3 app/hosttest/invalidation_headless_test.py ./build/hosttest/mint_headless
  # invalidation headless: enabled rebuild differs, disabled run serves stale text, status names the row
./build/hosttest/mint_program_recovery_test ./build/hosttest/mint_headless   # passed
ctest --test-dir build/hosttest -R 'invalidation|program_recovery|program_cache|program_platform|headless_script'
  # 100% tests passed, 6 tests
```

`program_recovery` takes ~135 s under ASan on the reviewer's run and had a 90 s
CTest cap; the cap is now 300 s. In the last run here it finished in 2.7 s.

## Phase B corrections

The `interprocedural_session_memory` and `interprocedural_type_session` fixtures
cache a caller's pseudo-C, patch a callee and compare the caller's updated memory
or type facts with fresh analysis. Before the correction, the Phase B run failed
with `new request never reuses pre-patch purity evidence` and `caller layout
reflects current callee access offsets`. The caller cache survived the callee
edit under a function-scoped pseudo-C row. Pseudo-C is now program-scoped for a
code patch because it consumes facts from transitive callees. Incremental
discovery, IR and CFG retain their local scope on topology-preserving edits.

The `invalidation` suite reads entry and interior addresses of the same function
after a local rename and an incremental code patch. Both cached keys must rebuild
even after the first read clears their owner's stale flag. It also checks that
both owners of a patched shared tail receive new IR, a patch spanning two
adjacent owners rebuilds the second owner's IR, and a patch which requires full
discovery discards keys outside the patched function. Both a topology change
and a mixed patch/metadata batch exercise full discovery.

The same suite checks a byte patch across code and explicitly typed data.
Discovery can remain incremental when its dependencies stay unchanged. IR must
still invalidate across the program under the table-patch row, because any
function can read the data.

The Phase B rerun used `build/state07-asan` with `MINT_HOST_SANITIZE=ON`.

```sh
cmake --build build/state07-asan --parallel 8 --target mint_invalidation_test mint_interprocedural_session_test mint_interprocedural_type_session_test mint_headless
ctest --test-dir build/state07-asan --parallel 4 -R '^(invalidation|invalidation_headless|interprocedural_session_memory|interprocedural_type_session)$' --output-on-failure
```

All four tests passed in 38.77 seconds. `invalidation` passed 337 assertions,
`interprocedural_session_memory` passed 89, and `interprocedural_type_session`
passed 184. The headless test confirmed updated renderings with invalidation
enabled and reproduced the old cached renderings with it disabled.

## Limits

- The rendered cache holds one report and one IR/CFG string per (address,
  owner). Function-scope invalidation evicts affected entries, and full
  discovery fallback or session replacement clears the render caches.
- The `function` extent is honoured for the rendered artifacts but the status
  flag is per artifact kind, so a status read says "stale" while reading an
  untouched function is a hit.
- The table is compiled in; a new artifact means touching the enum, the status
  surface and the test.
- `MINT_DISABLE_INVALIDATION` is read once at process start.
- Options are session-only and reset on every open.
