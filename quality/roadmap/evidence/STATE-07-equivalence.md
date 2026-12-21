# STATE-07 — incremental, restored and fresh-full results are the same revision

Owner: `roadmap_b_state_07`. Task: roadmap section 7, STATE-07 (P0).
Suite: `app/hosttest/program_cache_main.cpp` → `mint_program_cache_test`
(`equivalenceBreadth`, three architectures).
Contract text: `docs/production/state-transactions.md` §11 and the table-patch
subsection of §10.

Nothing here uses device data or executes an analysed binary: three blobs are
built in the test, opened through `Session::openRawPath` / `Session::openPath`,
and analysed in-process.

## 1. What is compared, and from which source

`equivalenceBreadth` opens a fixture with a call graph, a conditional, a recovered
switch table, two user-typed pointer words and a seedable gap, then runs eight
edits. After **each** edit all three sources are compared pairwise:

- **incremental** — the live session that took the edit;
- **restored** — a reopen of the cache the edit published;
- **fresh-full** — an independent `Session` over a copy of the persisted overlay,
  forced through `reanalyze()` with `mode=full` asserted.

| Compared class | incremental vs fresh | restored vs fresh | restored vs incremental | x86-64 | AArch64 | ARM/Thumb |
| --- | --- | --- | --- | --- | --- | --- |
| function membership and extents | yes | yes | yes | yes | yes | yes |
| decode modes and entry evidence | yes | yes | yes | constant | constant | yes (`blx` → Thumb) |
| CFG edges and predecessors (+ exception edges) | yes | yes | yes | yes | yes | yes |
| switch case mapping (`case -> target`) | yes | yes | yes | yes | constant | constant |
| callees, callers and xrefs | yes | yes | yes | yes | yes | yes |
| summaries and prototypes (ABI text) | yes | yes | yes | yes | yes | yes |
| types and type bindings | yes | yes | yes | yes | yes | yes |
| pseudo-C and IR facts (+ named/typed anchors) | yes | yes | yes | yes | yes | yes |

Every row is compared on every architecture, including the ones marked
*constant*; the edit sequence asserts that a class actually moved where the
fixture can move it. Counts alone never decide a row: the case mapping keeps the
target *set* across the remap and only moves the labels, so a set- or count-based
assertion would pass over the defect in §2.

The edit sequence, one line per step, `mode=` as the analysis reports it:

| # | Edit | Expected path | Class it moves |
| --- | --- | --- | --- |
| 1 | name the entry, comment the default arm | `metadata` | pseudo-C, summaries |
| 2 | define `Packet`, declare a prototype at the callee | `metadata` | summaries, prototypes, types |
| 3 | type two pointer words as `Packet*` | `full` | xrefs, pseudo-C |
| 4 | patch a case-body immediate | `incremental` (exactly 1 function) | pseudo-C, IR |
| 5 | remap the table (case 0 ↔ case 2) | `full` | case mapping (target set unchanged) |
| 6 | redirect a call to a new callee | `full` | callees, callers, membership |
| 7 | seed a function in the gap | `full` | membership, summaries |
| 8 | patch the **seed's own** conditional to a jump | `full` | edges, predecessors |

Step 8 targets a conditional inside the seeded function so the comparison can
assert that the switch mapping survives the patch. Both targets of the branch
are local to the seed. Section 5 covers the branch to a neighboring entry.

## 2. The defect this suite found

**Symptom** — step 5, on x86-64. The incremental source rendered the pre-remap
case labels while the fresh analysis rendered the new ones:

```
FAIL: table remap: incremental vs fresh-full — differs in pseudo-C and IR facts
pseudo-C and IR facts
line 173, column 14
  current:         case 0ULL:
  full:            case 2ULL:
```

`case 0ULL` against a table that maps case 0 to the other body is a wrong answer,
not a formatting difference: following the label lands in the wrong arm.

**Root cause** — two layers, both real:

1. The remap is edited with kind `patch` at `tableBase` / `tableBase + 8`. Those
   bytes sit above the code and belong to **no decoded function**, so
   `Session::invalidateArtifacts` could not map them and recorded the raw address.
   The original `code-patch` row gave `case-tables=pseudo-c=ir=function` extent, and a raw
   address never matches a function-keyed staleness lookup: `case-tables` stayed
   reported as `current`.
2. The CFG/`structurer`/`emitter` read `function.resolvedIndirectJumps`, the only
   producer of case labels. Discovery did re-prove the remapped table during the
   full pass, but the rendered report cache was never told the revision moved, so
   the pre-edit `DecompileReport` was served verbatim from `renderedReports_`
   under a still-current pseudo-C epoch.

`Session::invalidateArtifacts` applies the `table-patch` row when a patch reaches
no known function or includes bytes outside decoded instructions. STATE-06
extended this rule to cover mixed code/data patches and made pseudo-C
program-scoped even for ordinary code patches. Discovery can still stay
incremental for instruction-only patches that preserve flow. Proven in the suite:

```
PASS  statusField(session,"functions") == "1"   (after the case-body patch)
PASS  "a code patch reanalyzes one owning function"
PASS  mode(session) == "incremental"            (after the case-body patch)
```

and the fallback direction is asserted before the labels are re-derived:

```
PASS  "ir STALE by table-patch" and "pseudo-C STALE by table-patch" in derived-status
```

The original row-selection mutation (`if(false &&`) produced this failure before
the STATE-06 changes:

```
FAIL: a table remap is a program-wide table patch (revision=10
renders ir=10 pseudo-c=13 cfg=10
discovery current built@10
ir STALE by code-patch at revision 10 built@8
ssa current built@10
references current built@10
pseudo-c STALE by code-patch at revision 10 built@8
cfg STALE by code-patch at revision 10 built@8
case-tables current built@10
```

with the derived-status check muted as well, the original red returns verbatim
(`current: case 0ULL` / `full: case 2ULL`). Restoring the two lines makes both
pass.

## 3. Mutations — one substitution per class

Each class of each source is replaced by its pre-edit value and must fail in
**exactly** that class. Failing lines, incremental source then restored source,
x86-64:

```
mutation function membership and extents caught: line 1, column 7 /   current: stats 23 3 9 8 1 0 0 0 0
mutation decode modes and entry evidence caught: line 3, column 6 /   current: fn 4224 arch 2 2
mutation CFG edges and predecessors caught: line 4, column 19 /   current: block 1 4112 4119 2 3 ->4:1 ->2:2 <-0
mutation switch case mapping caught: line 1, column 1 /   current:
mutation callees, callers and xrefs caught: line 3, column 15 /   current: callee 4096 4240
mutation summaries and prototypes caught: line 4, column 7 /   current: abi 4224 No authoritative prototype…
mutation types and type bindings caught: line 3, column 5 /   current: ssa:243d80852c4d37dd:0	v0		8	ssa
mutation pseudo-C and IR facts caught: line 3, column 11 /   current: _start  (19 machine insns -> 77 ir ops)
```

AArch64 (same eight classes, `case mapping` reported as an explicit no-op because
the fixture has no recoverable table):

```
mutation decode modes and entry evidence caught: line 3, column 6 /   current: fn 4224 arch 1 1
mutation CFG edges and predecessors caught: line 3, column 19 /   current: block 0 4096 4120 2 6 ->3:1 ->1:2
```

ARM/Thumb, including the interworking class:

```
mutation decode modes and entry evidence caught: line 3, column 6 /   current: fn 4224 arch 1 1
mutation CFG edges and predecessors caught: line 3, column 19 /   current: block 0 4096 4120 2 6 ->3:1 ->1:2
```

An equal-length edit is caught too: one field is appended to the decode-mode view
and the comparison must still differ (`"a view of identical length still fails when
one field moves"`).

The case-map mutation is the one that would have caught §2 on its own: serving the
pre-edit `case -> target` pairs fails the `switch case mapping` block even though
targets, edges and counts are identical.

## 4. Commands and real output

```
$ cmake -S app/hosttest -B build/state07 -DCMAKE_BUILD_TYPE=Debug
$ cmake --build build/state07 --target mint_program_cache_test -j8
$ ./build/state07/mint_program_cache_test
x86-64 source equivalence breadth passed
arm64 source equivalence breadth passed
arm source equivalence breadth passed
Program cache contracts: 3000 checks, 0 failures        (exit 0)

$ ctest --test-dir build/state07 -R 'program_cache|program_recovery|program_platform|invalidation|x86_pic_switch|indirect_flow'
1/7 Test  #8: program_platform .................   Passed    0.34 sec
2/7 Test  #9: program_cache ....................   Passed   25.08 sec
3/7 Test #10: program_recovery .................   Passed    5.50 sec
4/7 Test #11: invalidation .....................   Passed    1.34 sec
5/7 Test #24: indirect_flow ....................   Passed    0.39 sec
6/7 Test #51: x86_pic_switch ...................   Passed    7.13 sec
7/7 Test #65: invalidation_headless ............   Passed    0.92 sec
100% tests passed out of 7
```

Sanitizers (ASan + UBSan, `halt_on_error=1`), same suite:

```
$ cmake -S app/hosttest -B build/state07-asan -DCMAKE_BUILD_TYPE=Debug -DMINT_HOST_SANITIZE=ON
$ cmake --build build/state07-asan --target mint_program_cache_test -j8
$ ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    ./build/state07-asan/mint_program_cache_test
Program cache contracts: 3000 checks, 0 failures        (exit 0, real 20.3 s and 25.4 s over two runs)
```

No sanitizer report. Runtime against the CTest timeout: the suite now carries
`TIMEOUT 300` (`app/hosttest/CMakeLists.txt`); measured 16–25 s at `-O0` and 20–25 s
under ASan, so the margin is ~12×.

## 5. Branch to a neighboring entry

`neighboringBranchContract` changes an AArch64 seed's `b.eq 0x1080` to `b 0x1080`.
An independent call already discovers `0x1080`. After patch, undo and redo, the
test compares all eight fact classes across the live edit, a restored cache and
fresh discovery over an independent copy of the persisted overlay.

The previously reported difference in membership and CFG could not be reproduced
on the current implementation. The live and fresh sessions retain `0x1080` as an
independent call-discovered entry and share its reached instructions with the
seed at `0x1070`. A second case explicitly declares `0x1080` as a function
boundary before the same patch. All three sources keep that body exclusive to
`0x1080`. The regression asserts both ownership cases directly.

The Phase B rerun with `MINT_HOST_SANITIZE=ON` passed `program_cache` in 29.09
seconds with 3068 checks and zero failures. An additional headless run repeated
the full eight-step AArch64 fixture with the neighboring branch and copied the
persisted overlay into a separate project. Live analysis and cacheless
`reanalyze` both printed the CFG blocks `0x1070–0x1078` and `0x1080–0x1088`, and
both retained the independent `0x1080` entry.

## 6. Limits

- Pointer values inside snapshot strings and the discovery order of the function
  vector are not compared: both are container identity, not revision facts.
- `case mapping` needs the x86-64 recognizer, which requires an ELF64 container
  with a non-writable data segment; AArch64 and ARM run the same class as an
  explicit no-op.
- `decode modes` can only move on ARM from a raw single-ISA blob; the class is
  compared but constant on x86-64 and AArch64.
- The fixture is a blob, not a compiled program: the compared pseudo-C and
  summaries describe a synthetic body, and no exception edge is present (the class
  is still compared — `exceptionSuccessors`/`exceptionPredecessors` are in the
  edge block).
- The oracle reads the same authoritative overlay, so an overlay defect is
  invisible here; that half stays with `program_recovery`.
