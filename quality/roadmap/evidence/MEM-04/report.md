# MEM-04 — Facts about allocations, published addresses and objects

Outcome: the corpus decided which facts the convention model of MEM-03 gets. Allocations and published addresses
came with that model. What was missing most were the slots where a function puts registers of its caller aside; they
now have a rule of their own. Design, exceptions and assumptions: `docs/production/memory-effect-model.md`.

Loads from the own frame with a known store, up to 391 functions of four stripped programs
(`corpus-2026-12-23.txt`):

| Program | Loads | Before | Now | If nothing ever reached the frame |
| --- | --- | --- | --- | --- |
| googletest, AArch64 | 2726 | 694 | 1300 | 1628 |
| googletest, x86-64 | 2507 | 644 | 1045 | 1396 |
| Lua, AArch64 | 2237 | 1363 | 1725 | 1884 |
| Lua, x86-64 | 2072 | 1182 | 1346 | 1749 |

What the corpus says about each kind of fact:

- **Registers put aside.** An address of a local variable does not reach these slots. Of 2092 reloads of such
  registers that were lost before, 1528 are known now. Copies of registers that somebody else is shown are excepted.
- **Published addresses.** Without them 4 to 30 of the loads above are lost.
- **Allocations.** They change the table by one load at most. They give a call result an identity and a size: in
  googletest for AArch64 123 results are new objects, 73 of them with a constant size.
- **Bounds of locals.** Not built. The rule that spares what lies below the lowest given address finds at most 69 more
  loads and is wrong for a callee that writes downwards.
- **Contents of an object per place in the code** instead of one set for the function: at most 5 more loads per
  program. Not built.

Every part can be switched off by itself and has its own cases.

Tests (`tests-2026-12-23.log`):

- `memory_effect_rules`: 72063 checks. 30 new cases for the saved registers run on eight conventions.
- `memory_effect_oracle`: random programs now show copies of registers to code that changes them. One run took 32000
  programs with 79801 functions and 94.6 million comparisons of loads; no difference.
- `memory_trace`: compiled code in the interpreter, with an interception stub for seven targets: 405412 checks, no
  difference. The known dependencies rose from 2748 to 5029.
- 191 variants of the model with one deliberate mistake each: the rules find 182, the oracle 4 more. The other five
  change nothing that can be observed.

Limits: apart from the saved registers the frame is one object. A hand-written stub whose copy of the registers begins
with something else than a register is not recognized as a copy. No heap recovery and no general points-to solver, as
the roadmap allows. Reviewed only by the author.

## Corrections after closing

Work on TYPE-04 used the model for more functions and found four defects. They are fixed, with a rule for each:

- An address in a loop could change back and forth until the budget was gone; the function then had no model.
- On 32-bit x86 an argument could be named after what a callee returned, which is a place behind it.
- A register that a function puts aside again after a reload ended the model for its callers.
- Processor modes and flags that nobody reads (RISC-V rounding mode, Thumb carry) turned a call into a barrier.

The table above was measured again and did not change. `memory_effect_rules` now has 75229 checks, `memory_trace` finds
5035 dependencies in 405412 checks, and a new run of 32000 random programs had no difference. Of 207 variants with one
deliberate mistake 202 are caught: 196 by the rules, 4 by the random programs and 2 by the layout rules. The other five
change nothing that can be observed.

The first run of these tests with AddressSanitizer stopped in the interpreter of `memory_effect_oracle`: one program
called itself 211 times, more than the stack of a thread holds. The interpreter now gives up at 128 nested calls. The
model itself had no report.
