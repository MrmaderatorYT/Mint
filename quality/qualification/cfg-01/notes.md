# CFG-01 — entry evidence, and not absorbing the neighbour

Task: distinguish proved function entries, candidate roots, shared code, tail exits and
data read as code; do not absorb a neighbouring function just to make one CFG look
complete.

## The five states

The classification is a field on `Function` (`EntryEvidence`), derived once after discovery
and after every restore/reproof, never a per-surface re-guess. Precedence is fixed and is
the reason the states are ordered rather than OR-ed:

| State | Decided by | Outranks because |
| --- | --- | --- |
| `proven` | authoritative origin (entry point, symbol, initializer, PLT, JNI export, user entry, unwind, DWARF), or `kCallTarget` that an exact direct/indirect call site reaches | it is the only state that asserts a function starts here |
| `candidate` | unproved origin with a real control transfer, not called, not fallen into | honest "root, unproved" |
| `shared` | the entry bytes are also interior code of another discovered body (a jump keeps it there) | it changes navigation: two entries reach the bytes |
| `tail-exit` | some other body's last instruction falls off its end into this entry and no call reaches it | a fall-off is not a call and must not be shown as one |
| `data?` | unproved, not called, not fallen into, and the body has no control transfer at all | a linear run with no terminator is more likely data than a function |

`shared` outranks an exit; an exit characterises the *target*, so the exiting body stays
`proven`. The relation is inverted from `Function::exitedTo` before grading.

## How the split is decided

1. `detachAbsorbedEntries` cuts every body at another entry it only walks into. An entry a
   branch in the body targets is *shared* and stays; as a result block boundaries fall out
   of membership and a single coalesced block cannot hide the fusion.
2. A cut needs a target entry, and an absorbed neighbour is already decoded, so the sweep
   never seeds it. `seedInteriorEntries` (AArch64, sweep enabled) seeds a root at every
   prologue-shaped interior instruction (frame push, stack allocation, `paciasp`) before
   the map is finalized. Roots are `linear-sweep` origin, i.e. unproven.
3. A symbol extent that already claims the address wins over the heuristic: an interior
   prologue inside `stp x29, x30` … `size` stays a basic block of that function. Without
   this, `names_match` in the demo fixture was split at its `memcmp` path.
4. `restore` recomputes the same cuts and exits through the boundary list, so a cache file
   without the derived fields validates instead of reading a correct cut as "instructions
   the flow does not reach".

## Output surfaces

* `CodeAnalyzer::Stats` buckets (`provenEntries`, `candidateEntries`, `sharedEntries`,
  `tailExitEntries`, `dataEntries`) and the session coverage report;
* `Session::provenanceText` — `Entry evidence:` plus `Falls off its end into:`;
* JSON export — per-function `entryEvidence` and `exitsTo`;
* headless `functions` — an evidence column, so a candidate never prints as a plain
  function;
* `mint_probe` — an `entry evidence` block and a per-function tag;
* JNI `nativeStats` — five appended counters (`STAT_*` 8..12, `STAT_COUNT` 13).

## Tests

`app/hosttest/function_origin_main.cpp` (new ctest `function_origin`, registered next to
`control_flow_ast`) — every case is a pair, positive and negative, and asserts the
classification rather than "no crash":

| Case | Positive | Negative |
| --- | --- | --- |
| second function by fall-through | split, first body records `exitedTo`, target is `tail-exit`, exiting entry stays `proven` | neighbour without a prologue stays merged, no exit |
| code island behind a jump table | island is its own `tail-exit` function, the block before does not own it | non-prologue island stays swallowed by the preceding block |
| proved call target | exact `bl` target is a function and stays `proven` | same target reached by `b` is not a function and stays in the branching body |
| shared code | jumped-to interior prologue is `shared` and still owned by the branching body, and is not an exit | — (same case carries both halves) |
| symbol claim | — | a symbol extent suppresses the heuristic split (`origin` authoritative, named) |
| unproven root not printed as a function | gap prologue is a `candidate`, the headless row contains `candidate` and not `proven` | same gap without a prologue is never decoded and never a function |
| names | all five states have distinct names | — |

`app/hosttest/function_origin_probe_test.cmake` (pre-existing) now also requires all five
buckets in the probe report and at least one `proven` entry.

## Commands and results

All run in `build/blk-07` on macOS with the Debug sanitizer configuration.

```
cmake --build build/blk-07 --target mint_function_origin_test mint_headless mint_probe
./build/blk-07/mint_function_origin_test ./build/blk-07/mint_headless
  -> "Function origin contracts: 62 checks", exit 0
ctest -R "^function_origin$" --output-on-failure
  -> 1/1 Passed
ctest -R "^(function_origin|function_origin_probe|control_flow_ast|analysis_depth|x86_pic_switch|x86_tail_calls|tail_call_state|tail_call_ir|unwind|program_platform|program_cache|program_recovery|indirect_flow|exception_metadata|elf32)$" --output-on-failure
  -> 15/15 Passed (0.64 s)
```

## Decompiled output that moved

Only bodies that a cut splits, and only when no symbol claims them.

* Fixture with a stripped second prologue reached by fall-through: before the change one
  body ran through the neighbour and decompiled to `return 0x2;` — the neighbour's `ret`
  silently terminated the first function. Now the first body ends at the edge and emits
  `/* Missing continuation after recovered block (0x1000) */` + `__builtin_trap`, and the
  neighbour is its own `tail-exit` function.
* Demo fixture `libmintdemo.so` is unchanged (16 functions, all `proven`): its interior
  prologue inside `names_match` is claimed by the symbol, so nothing is split.
* `workspace-demo-aarch64-stripped.elf` is unchanged: its roots are unwind metadata, and
  every body ends in a terminator rather than swallowing a neighbour.

## Limits

* The interior-prologue oracle is AArch64 only, like the sweep it extends. On x86-64 an
  absorbed neighbour is only cut when it is already an authoritative root (symbol, unwind,
  relocation) — there is no prologue vocabulary the engine trusts on variable-width code.
* A cut body's decompiled C currently ends in the "missing continuation" trap instead of a
  synthesized tail transfer to its `exitedTo` target. The CFG and `exitedTo` carry the
  proof; emitting a call/tail there is CFG-04/CFG-05 work.
* An interior prologue outside any symbol extent is still a heuristic: it is reported as
  `candidate`/`tail-exit`, never `proven`, and per the fixture above a false split is
  visible rather than silent.
