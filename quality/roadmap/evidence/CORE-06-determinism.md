# CORE-06 · determinism of one analysis over identical inputs

Task: CORE-06 / P0, phase B — same bytes, Program, options and engine identity must yield the
same semantic result regardless of traversal order, with stable IDs/ordering for regressions and
exports.

## Change

1. `app/src/main/cpp/mint/analysis/code_analyzer.cpp` — `functions_` is now sorted by entry
   **before** `decodeExceptionHandlers()` and the CFG/warning loop instead of after them (the later
   sort is kept). Both passes iterate the list and emit per-function text, so their warning order
   followed the descent worklist; the first decode of a landing pad shared by two functions also
   took its decode mode from whichever entry was visited first. Bodies are complete at that point
   and nothing between the new location and the old one depends on list order.
2. Same file + `code_analyzer.h` — new private `publishWarnings()` sorts `warnings_` and applies
   the 256-entry cap **after** sorting, and is called at every publication point: the end of
   `analyzeDiscovery()` (after the candidate/data warning, which is itself the last emitting site
   there) and all three successful returns of `analyze()`, which appends the switch-discard and
   indirect-flow-limit warnings afterwards. An earlier revision sorted mid-function and claimed in
   its comment to be "immediately before publication" while three `addWarning` sites still
   followed; that comment is now true.

No reformatting of neighbouring code; the rest of the uncommitted diff in that file belongs to
other CORE tasks.

## Test

`app/hosttest/determinism_main.cpp` (new, registered as `determinism` and
`determinism_compiler_corpus`, label `prod006`). Every check compares independent runs and asserts
semantic equality, not a stored snapshot:

- equal analysis for a plain rerun, for two shuffle seeds over the caller-supplied debug roots,
  user roots and excluded ranges, and for a fully reversed root/range order;
- instruction addresses, function entries, `callees`, `exitedTo`, `callers` and CFG blocks/edges
  are required to be canonical, and published warnings are required to be sorted;
- **whole-program export**: `callGraphText`, `exportJsonText`, IR, CFG and pseudo-C for *every*
  function (cap 200, see limits) plus three reference dumps, byte-identical between two
  independent Sessions;
- **decompiler call order**: the same functions decompiled in reverse and in shuffled order must
  return identical pseudo-C **per address** (a map keyed by entry, first differing line reported);
- **concurrency**: two Sessions analyse the same bytes in two `std::thread`s and must agree with
  each other and with a sequential run, compared by a fingerprint of entries, names, origins,
  completeness, body/callee counts and warnings;
- negatives, so none of the equality is vacuous: the permuted list must really differ from the
  sorted one, flipping a byte of an actually decoded instruction must change both the analysis and
  the exports, and a changed instruction budget must change the analysis.

The byte flip targets decoded instructions rather than a fixed `.text` offset: `fileOffset + 3`
passed vacuously on `corpus/x86_64-O2.elf`.

### One correction found while extending the test

The first version of the call-order case concatenated `address + pseudo-C` per function and
compared strings, which is order-sensitive by construction: reversing the call order also reorders
the headers, so it reported a difference that did not exist per function. The comparison is now a
`std::map<Address, std::string>`; with it, both orders agree.

## Commands and results

Host tree built with ASan/UBSan. Every result below was run.

| Command (cwd `build/hosttest`) | Result |
| --- | --- |
| `cmake --build . --target mint_determinism_test -j 8` | ok |
| `./mint_determinism_test ../../app/src/main/assets/libmintdemo.so` | pass, `843 checks over 1 fixtures` |
| `ctest -R '^determinism'` | 2/2 passed (12.4 s, 2.1 s) |
| `ctest -R '^determinism$' --repeat until-fail:20` | 20/20 passed (31.2 s) |
| `ctest -R '^determinism_compiler_corpus$' --repeat until-fail:20` | 20/20 passed (270 s) |
| `ctest -R 'determinism\|program_cache\|exception_metadata\|x86_switch\|native_compiler_corpus'` | 6/6 passed |
| `ctest -R '^real_exception_metadata$' --repeat until-fail:5` | 5/5 passed |

The two 20-repeat runs are what keeps the concurrency case: it never flaked across 20 repeats of
the shipped fixture and 20 repeats of the four-ISA corpus set.

Covered fixtures: `libmintdemo.so` plus `aarch64-O2.elf`, `arm-O2.elf`, `thumb-O2.elf` and
`x86_64-O2.elf` from the generated corpus — four different decoders, so an order-sensitive pass
cannot hide in one.

## Honest note on before/after

The determinism suite is green **before** the two product fixes as well. The two exception-warning
sites are the only per-function warning emitters, and no available fixture produces one under the
tested options (`aarch64-exceptions.so`, `aarch64-be-exceptions.so`, `x86_64-exceptions.so` all
analyse with an empty warning list), so the reorder is a guard rather than a reproduced repair.
Repeated process runs on unchanged inputs were already identical: hash-container iteration does not
vary between runs on this stdlib, so the exposure was caller-supplied order, thread order and
emission order — not process restart.

## `real_exception_metadata` (not caused here, and now green)

Earlier in this task it failed on `corpus/x86_32-exceptions.so`: `a protected block keeps an
exception edge to a decoded landing pad`. The reviewer reproduced it with the `code_analyzer.cpp`
hunks reverted, same message and same counts (18 functions, 169 instructions, 23 blocks, 6 edges,
8 incomplete), which rules this task out as the cause. On the final run of this branch it passes
(6/6 in the wider selection, plus `--repeat until-fail:5`, 5/5), so a concurrent change elsewhere
in the shared tree — `analysis/unwind_roots.cpp` was being edited during this work — closed it. It
is recorded here rather than claimed as a fix of this task.

## Remaining limits

- Warning ordering is only observable where warnings exist; no fixture emits the per-function
  exception warnings that motivated the reorder, so that half stays unexercised by evidence.
- Per-function export work is capped at 200 functions. Every fixture here is far below it (16–18),
  so no comparison is currently truncated; a larger binary would be.
- The concurrency case uses two Sessions with their own `CodeAnalyzer`s. Engine-wide shared state
  is the plugin/architecture registry and the disassembler's arch registry, both mutex-guarded;
  no lock was added and no shared analyzer instance is reused on purpose.
- Threading does not exist inside the analysis, so scheduling *inside* one analysis is untested —
  the case only covers two independent analyses racing over the same mapped bytes.
- Corrupt-input behaviour, budgets and cancellation are other tasks' coverage and are not asserted
  here beyond one instruction-budget negative.
