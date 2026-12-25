# Optimization soundness

Status of this page: `verified here` on the CORE-04 working revision. It records what every
optimization in the decompilation pipeline may and may not conclude, which hazard each one has to
survive, and the test that fails if it does not. The suite is
`app/hosttest/optimization_soundness_main.cpp` (`optimization_soundness_c` in CTest), and it runs
the emitted C under `-fsanitize=undefined -fno-sanitize-recover=undefined`.

The rule the whole page comes down to: **an incomplete fact never justifies a transformation.** A
missing effect description, an unknown callee, an unknown address or an exhausted bound has to end in
*less* optimisation, never in a confident wrong result.

## The optimizations that exist

| Pass | What it may do | What it must never do |
| --- | --- | --- |
| `normalizeRegisterAccesses` | Rewrite a narrow register access into a whole-unit extract/insert with explicit `trunc`/`zero_ext`/`shl`/`and`/`or` | Assume a narrow write clears the rest of the unit, or drop an access it cannot normalize without counting it in `NormalizeStats::unnormalized` |
| `simplifyIr` constant folding | Fold an op whose operands are all constants **and** whose result fits a 64-bit varnode at the destination width | Fold a 128-bit destination, fold across an unknown operand, or lose a trap shape |
| `simplifyIr` dead-write removal | Remove a definition no later op can observe | Remove a store, a call, an intrinsic, a fence, an atomic op, a physical register write that a later call/intrinsic/ABI may read, or the native result register |
| `bindKeptRegisters` (`analysis/kept_registers.h`) | Note in a direct call the scratch registers that the code of the callee, and of everything it calls, never writes | Assume that for an import, an indirect call, a call through the linkage table or with a landing pad, an incomplete body, or more than 64 functions |
| `buildSsa` | Rename whole-unit register storage, place phis at joins | Treat two narrow fields of a unit as one value, or let a clobber disappear from the def-use chain unless `bindKeptRegisters` noted that register |
| `decompileSsa`/`simplifySsa` | Propagate copies, drop unused pure definitions and trivial phis | Drop a definition still read implicitly by an opaque op or returned from the function |
| `reduceForDisplay` (`ssa_reduce.h`) | On a copy of the finished SSA that is used only for text: rewrite a pure instruction as a shorter one with the same bits, or as its value when all operands are constants | Change the number, width or bits of a value, touch an effect, a pinned (user-named or user-typed) value, or feed any analysis |
| `analyzeMemory` (`memory_analysis.h`) | Publish reaching-definition, call-effect and alias *evidence* | Insert phis, rewrite a load, delete a store, or claim read-only without a validated callee body |

`analyzeMemory` is evidence only (`memory_analysis.h:121`). No load is folded and no store is
eliminated today, so the load/store half of this page is about what the evidence is *allowed to
claim*, which is where type recovery and call-effect summaries read it.

## Hazard × optimization

`keep` = the fact/optimization survives, `kill` = the fact is dropped, `explicit` = the case is
represented but not proven.

| Hazard | Folding | Dead-write / store | Memory evidence | Emitted C |
| --- | --- | --- | --- | --- |
| Destination narrower than the operands | result masked to the destination width (`foldConstants()` → `maskFor(size)`) | `dest.overlaps(...)` is width-aware | access extent from the access width | `unsignedCast(width, …)` on the result |
| Sign / zero extension | `sign_ext` extends from the *source* width, `zero_ext` masks | overlap compares storage, not signedness | none | cast from the operand's `signedType`/`unsignedType(width)` |
| Overflow (add/sub/mul wrap) | unsigned arithmetic, result masked | none | none | evaluated in an unsigned type, so wrap is defined |
| Shift count above the width | `kill`s the raw count: count is reduced modulo the destination bit width first | none | none | count masked to the destination width before the C shift |
| Signed right shift | `sign_ext` then arithmetic shift | none | none | `(intN_t)` cast then `>>`, result cast back to `unsignedType` |
| Division trap (`b == 0`) | not folded; IR says `may_trap` | kept regardless of use | a call barrier at the divider | host traps where the target traps; excluded from the equivalence run |
| Division overflow (`INT_MIN / -1`) | not folded | kept | as above | same, both narrow and wide |
| Uninitialized value | folding needs both operands constant | an entry value has no definition and is never removed | `reachingStore == kNoValue` and `reachingValue == kNoValue` | `op_undefined()` |
| Flags | flag ops fold only as themselves | `set*Flags` side effects keep the arithmetic op | none | flag state is a variable, not a recomputation |
| Volatile / repeated load | not folded | the load op is side-effecting | both loads recorded | both loads emitted |
| `atomic_*` | not folded | `isAtomicMemory` → side effect | atomic load is a load; any RMW/store is a barrier | `__atomic_*` builtins, sequential ordering |
| `memory_fence` | not folded | side effect | barrier | named fence |
| Unknown-address store | n/a | kept | `kill`s every fact whose bytes it may overlap | explicit `*(…)` store |
| Unknown / indirect call | n/a | kept | `kill`s every memory fact; `callBarriers` counts it | `call(address)` |
| Scratch register behind a call | n/a | a write in front of the call stays when the register is noted as kept | none | the value from before the call where it is kept, `op_undefined()` + `partial` otherwise |
| Address behind `fs` or `gs` | the base is a register, so the sum is never a constant | kept | the place is unknown and may alias anything | `in_fs_base + offset` |
| Known-target call with a validated body | n/a | kept | `keep`s facts only for bytes the published may-write set does not cover | inlined `call(…)` |
| `intrinsic` (unmodelled opcode) | not folded | side effect, always kept | barrier | `op_undefined()` + `partial` |

## Shorter text

Every analysis reads the SSA from `buildSsa`. Only the C text is written from the reduced copy.
A statement is left out when the value is pure and nothing in the text reads it; stores, calls, traps,
fences and unknown operations are always written. If the emitter meets a value it did not count, it
starts again with that value declared.

A choice disappears when both sides are the same wherever the condition holds, as `x == y ? x : y`, or when a branch on
the way has already tested the condition. The bits that a value can have are found once for all values, because they feed
each other around a loop. When that does not settle, every value can have all bits.

`expression_reduction_c` checks the rules. It builds 12 000 random computations at widths 1, 2, 4 and 8 and 6 000 random
functions with branches and loops, and evaluates them with its own code. Every value must have the same bits before and
after the pass, in every step. The C of 800 of them is compiled under UBSan and must return the evaluated result. Some compare floating-point
numbers through flags or the status word of the x87, see
[the registers of the x87](semantic-suite.md#the-registers-of-the-x87).

Two consequences worth stating plainly:

- An **unknown pointer may alias anything.** An argument-relative or otherwise unbounded store kills
  every absolute fact, even one that looks far away. Only a provably disjoint address (a different
  absolute range, or a disjoint offset on the same root) keeps its fact. `barriers()` and
  `narrowOverlap()` in the suite assert both halves of that pair.
- A fact re-established **after** the barrier is proven again. The loss is of stale facts, not of
  memory evidence.

## Machine semantics for undefined source behaviour

The host is not the target. Each lifter translates its ISA into MintIR, whose shift operations
reduce the count modulo the IR result width. The folder, interpreter and C emitter apply that same
IR rule. An ISA with a different count rule must express it in the lifted operations.

| Case | Machine semantics | Where |
| --- | --- | --- |
| MintIR shift count ≥ result width | count reduced modulo the IR result bit width | `foldConstants()`, `Executor::binary`, `ExprBuilder::operation` |
| x86 scalar SHL/SAL, SHR and SAR | five-bit count for byte, word and doubleword operands, six-bit count for quadwords. For byte and word shifts, extend to 32 bits before the shift and truncate the result. SAR sign-extends the original operand. | `LifterX86` |
| Signed right shift | arithmetic | same three |
| Narrow arithmetic | wraps at the destination width, upper bits untouched until the insert | `normalize` insert + masked fold |
| Divide by zero | no value (`unknown` in the interpreter); the host faults | `Executor`, inline `/` in the emitter |
| `INT_MIN / -1` (narrow and wide) | no representable quotient → `unknown`; the host faults | same |
| Wide quotient that does not fit the destination | truncated to the destination width (documented limit, not a fault) | `Executor`, `ExprBuilder` |

The emitted C never relies on a shift count the host would reject, and never on a division the host
would call UB without the target agreeing. `-fno-sanitize-recover=undefined` makes a regression here
abort the test instead of producing a plausible number.

Cases with no total machine result (division by zero, `INT_MIN / -1`) are **excluded from the
executed-C equivalence run with a reason**: their value is `unknown`, so there is nothing to compare.
They are still checked in the interpreter and still have to decompile to `complete`.

## What the tests do

`optimization_soundness_main.cpp` builds one fixture per case and, for each:

1. executes the **raw** IR and compares it with an oracle computed in the test with explicit masking
   and sign extension — the untransformed machine code is the oracle, not a second run of the pass;
2. runs `normalize` + `simplifyIr` and asserts the transformed IR executes to the same value
   (or to the same `unknown`);
3. decompiles the raw IR, requires `complete`, and records the emitted C for the sanitized
   compile-and-execute test, which compares the same function against the same oracle.

Corpus: four destination widths × arithmetic, logical, shift (counts 0, 1, 2, width−1, width,
width+1, 31, 32, 63, 64, 255), comparison, extension, truncation, division and remainder cases,
plus both trap shapes, plus constant-operand folding cases. 354 cases execute as C; 18 are trap
cases.

The raw IR suite checks consistency between MintIR consumers. The x86-64 production
ELF64 suite checks the lifter separately with assembled byte and word SHL, SHR and SAR.
Its oracle follows the five-bit count and repeated single-bit operations in
[Intel's SAL/SAR/SHL/SHR instruction reference](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1890).
It checks the full EAX return value, ZF at zero and nonzero masked counts, and
the audit case `SHL AL, 8` with `AL=1`. Only Mint's generated C is executed.

The negative fixtures are separate and assert the memory contract directly: for an unknown-address
store, an indirect call, an intrinsic and an atomic store, the stale `0x4000` and `0x5000` facts must
both be gone and the fact re-established after the barrier must be present; a visible partial
overlap at `0x4004` must kill `0x4000` while `0x5000` survives. A further fixture asserts two
identical loads stay two loads.

## Limits

- The wide-divide quotient that does not fit the destination is **truncated, not faulted**. x86 raises
  #DE there; the emitted C returns the low half.
- Rotates, bit counts, byte swaps and the multiply-high pair are emitted inline. The remaining named
  helpers are defined in [`mint_pseudo_c.h`](../user/mint_pseudo_c.h), except the ones that stand for an
  unknown value or target.
- Memory evidence is single-threaded: an atomic load may be "proven" from a preceding plain store, and
  ordering strength is not an IR field. That is the ISA-04 gap, not this one.
- `analyzeMemory` treats every atomic RMW as a full barrier regardless of width, so an atomic 1-byte
  RMW kills an 8-byte fact it cannot reach. Conservative, not wrong.
- The suite covers AArch64 IR shapes. x86 `div`/`idiv` byte and wide forms are covered through their
  IR opcodes, not through lifted x86 bytes.
