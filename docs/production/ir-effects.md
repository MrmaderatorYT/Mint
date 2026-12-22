# Opcode effects and explicit unknowns

Every MintIR opcode carries an effect row (`OpEffects` in
[ir_op.h](../../app/src/main/cpp/mint/ir/ir_op.h)). The row answers the same
questions for every op, so no pass has to keep its own list of "the ops that
matter":

| Dimension | Meaning |
| --- | --- |
| `control` | falls through, terminates, or unknown |
| `memoryRead` / `memoryWrite` | may touch general memory |
| `memoryEscape` | the accessed address is not a provable root |
| `registerRead` / `registerWrite` | **implicit** register accesses the operands do not name |
| `flagsRead` / `flagsWrite` | the same for the individual flag bytes |
| `mayTrap` | may fault, throw or otherwise not return normally |
| `ordering` | may not be reordered with surrounding accesses |

Each dimension is three-valued:

- `Effect::kNone` — proved absent. A pass may optimise on it.
- `Effect::kMay` — a known possibility. A pass must stay conservative.
- `Effect::kUnknown` — nobody described it. A pass must stay conservative **and
  must not present the gap as a fact**.

## The fail-closed rule

`hasSideEffect(op)` is the predicate used to decide that an instruction may not
be deleted. It is derived, not listed:

```
hasSideEffect(op) =
    !opEffects(op).described()        // some dimension is unknown
 || control != fallsThrough
 || memoryWrite != kNone
 || registerWrite != kNone
 || flagsWrite != kNone
 || ordering != kNone
```

An opcode added without an effect row therefore answers "side effect", so
forgetting a row costs precision and never correctness. `opEffects()` on an
out-of-range opcode returns the same row, not an empty one. The two rows that are
entirely unknown are `kInvalid` (no instruction) and `kIntrinsic` (an instruction
the lifter does not model). `undescribedEffects(op)` names the unknown dimensions
for diagnostics and test failure text.

## Which opcodes are unknown, and why

Only `kIntrinsic` and `kInvalid`. Every other opcode is described, including the
cases where the *identity* of the access is unattributable:

- `kCall` / `kCallInd` name every dimension as `kMay` and leave `control`
  unknown. The ABI may write caller-saved units, read argument units and touch
  any memory, but which ones needs a callee body. `control` is unknown because a
  callee may not return and nothing here proves that it does.
- `kTailCall` is a terminator with `registerRead` may: the callee may read any
  register and this body cannot observe the value afterwards.
- `kLoad` / `kVectorLoad` / `kStore` / `kVectorStore` read or write memory, mark
  the address as escaping, and name `mayTrap` because a bad address faults.
- Division and remainder name `mayTrap` (divide by zero). The fault itself is not
  modelled, so the row is honest without the pass relying on it.
- Atomics read-modify-write and order; `kAtomicLoad` reads and orders;
  `kMemoryFence` orders without touching memory.
- `kTrap` terminates and names the fault.
- Floating point and SIMD arithmetic are `kNone` on every dimension. FP status
  flags are not modelled, so they are not claimed here; see
  [the semantic suite](semantic-suite.md#floating-point-and-vectors).

## What each consumer asks

- `simplifyIr` / `simplifySsa` (`ir/ir_simplify.cpp`) drop an instruction only
  when `hasSideEffect` is false, and keep a register write alive while any
  opcode reports `readsImplicitState` (an implicit register or flag read, unknown
  counting as may). This replaces the hardcoded "is it an intrinsic" tests.
- `hasSideEffect` itself lives in `ir_op.h` and is used by the decompiler's tail
  call contract and by SSA dead-code elimination.
- `buildDefUse` records clobber values — the definitions a call or intrinsic
  creates without an operand naming them — in `SsaDefUse::defs`.
- Memory SSA (`ir/memory_analysis.cpp`) still answers with its own barrier test,
  which names the same set. It is the one consumer not yet moved onto the table;
  its `memoryRead`/`memoryWrite` answers agree with the rows for every opcode.

## Limits

- A removed load or division may also have faulted. Faults stay unobservable
  until an exception model exists.
- `kIntrinsic` says nothing about *which* registers or bytes it touches, so the
  cost of exactness around it is a possible phi, a kept copy and a barrier, not a
  precise answer.
- Ordering strength is not a field (ISA-04): `ordering` says "do not move this",
  not which memory model applies.
