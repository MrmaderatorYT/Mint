# CFG-05 — an unproved transfer stays visible in pseudo-C

Outcome: a computed transfer Mint cannot follow stops at `__builtin_trap()` under a reason,
and the result stays `partial`. A `default` that Mint adds to a proved target set reads
`__builtin_unreachable()`.

## Reproduced defects

`mint_computed_transfer_test` was written first and run on the previous engine. It failed for:

- **ARM32 conditional transfers** (`bxeq r1`, `bxeq lr`, `popne {r4, pc}`, `ldrls pc, [...]`,
  `moveq pc, r1`). The taken path disappeared: pseudo-C had a comment, then the fall-through.
- **x86 `jrcxz`**. The CFG had two edges, pseudo-C a single `goto`.
- **x86 `loop`, `loope`**. The disassembler treated them as ordinary instructions, so the branch
  was missing from the CFG too. Capstone does not put them in its jump group.
- **A closed finite target set** (`csel` + `br`). Its invented `default` trapped as "Unresolved
  indirect transfer", although no path reaches it.

Fixed after reading the code, with a test but no run on the old engine: `loopne`, `xbegin`,
`iretq` (same classification gap), and the labelled form used above 4096 blocks, which dropped
the known targets of a computed branch.

An unresolved plain `br` was already correct and is covered by `control_flow_ast`.

## Changes

- `disasm/disassembler.cpp`: `loop*` and `xbegin` are conditional, `iretd`/`iretq` are returns.
- `ir/lifter_arm32.cpp`: a conditional PC write becomes a conditional branch with the real test.
  The target is computed only if that needs no load or register write; otherwise it is unknown.
- `ir/lifter.cpp`: a block whose last instruction is unmodelled but has branch edges gets a
  terminator with an unknown condition or target.
- `targetsProven` (CFG → IR → SSA): set only from a complete proof, in a function with no open
  flow, when every target is an edge. It is not saved; restore proves it again.
- `decompile/c_emitter.cpp`: the unreachable default, the labelled `switch`, and no `goto` to the
  first of several edges.

## Evidence

| Check | Result |
| --- | --- |
| [Computed transfer test](computed-transfers-2026-12-22.log) | 131 checks, 0 failures |
| [Full ctest](ctest-2026-12-22.log), ASan+UBSan | 118 of 120 pass |
| [JNI contracts](jni-2026-12-22.log) | 270 checks, 0 failures |

The two ctest failures are `production_upstream_elf64_*`: the upstream corpus is not fetched on
this machine. They failed the same way before.

## Limits

- A conditional ARM32 return (`bxeq lr`, `popne {..., pc}`) is shown as an unresolved transfer,
  not as a `return`, and its function stays incomplete.
- The conditions of `loop*`, `jrcxz` and `xbegin` are unknown values in pseudo-C.

## Separate observation

The first draft of the test used a chain of about 4200 blocks and overflowed the stack in the
recursive `Builder::renameBlock` (`ssa/ssa_builder.cpp`) under ASan. It is not part of CFG-05,
is not fixed, and has not been checked in a build without sanitizers. The test uses a shallow tree.
