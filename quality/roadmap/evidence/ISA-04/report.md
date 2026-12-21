# ISA-04 — atomic/exclusive/LOCK accesses keep their shape

Outcome: an exclusive, acquire/release or LOCKed access no longer collapses into a plain load plus
store. A64 `LDXR`/`LDAXR` lift to `kAtomicLoad`, `STXR`/`STLXR` to `kAtomicStore` plus an **unknown**
status register, x86 memory `XCHG` is atomic without a prefix, and every unsupported family stays an
explicit intrinsic barrier. Tests assert the lifted shape, not only the final value, and the claim in
the docs is limited to sequential evidence.

## Change

Before this task `LDXR`/`LDAXR`/`STXR`/`STLXR` became a bare `kIntrinsic` with no operand at all. The
intrinsic is a barrier, but it writes nothing: the loaded value never reached its destination register
(it kept the pre-instruction value) and the `STXR` status register was never defined, which is exactly
the register a retry loop branches on. x86 `XCHG` with memory was atomic, but only for the operand order
Capstone happened to print, and the LOCK fallback left the flags at stale values.

- `app/src/main/cpp/mint/ir/lifter_arm64.cpp`: new `liftExclusive()` used by the LDXR/LDAXR/STXR/STLXR
  family. Load form → `kAtomicLoad` into the destination. Store form → `kAtomicStore` of the data
  operand, then a `kUndefined` write of the status register (unknown, not the constant `0` a
  single-threaded run would observe, so `cbnz wN` stays a branch). Width from the `b`/`h` suffix or the
  data register, `[Xn]` addressing only, `wN` status only. Exclusive pairs (`LDXP`/`STXP`) and `CASP`
  keep the intrinsic fallback because two registers or two words cannot be tied to one op here.
- `app/src/main/cpp/mint/ir/lifter_x86.cpp`: LOCK is detected by scanning all four legacy-prefix slots
  instead of slot 0, so `66 f0 83 …` cannot lose it; the memory RMW path picks the memory operand from
  either slot instead of assuming index 0. The remaining LOCK families still emit an intrinsic, but now
  mark the six flags unknown, plus `RAX`/`RDX`/`RBX`/`RCX` for `CMPXCHG8B`/`16B`, so a stale flag is
  not read as the answer.
- `app/src/main/cpp/mint/ir/ir_op.h`: the atomic block documents what is and is not represented —
  ordering strength is not a field (emission is `acquire`/`release`/`seq_cst` and never weaker),
  reservation state is unmodelled, the reservation stays a barrier, and the claim is sequential.
- `app/src/main/cpp/mint/interp/executor.cpp` (shared, smallest correct fix): an executed intrinsic
  clears concrete memory, as an opaque call already did. Without it the interpreter kept pre-`LOCK ADC`
  bytes as if the RMW had been proven not to touch them.
- `docs/production/support-matrix.json` (`native_lift`, `native_ir_execution`, `elf64_scalar_lift`
  limits plus a dated lift observation), `docs/production/known-issues.md` (open ISA-04 gap),
  `README.md` (native coverage bounds).

## What stays a barrier

`LDXP`/`STXP`, `CASP`, `LOCK ADC`/`SBB`/`NEG`/`BT*`/`BTS`/`BTR`/`BTC`/`CMPXCHG8B`/`CMPXCHG16B`,
RISC-V `LR`/`SC`, all fences, and every operand form `liftExclusive()` does not validate. The monitor,
the ordering strength and therefore any cross-thread conclusion stay unmodelled; nothing here claims
multithread equivalence from a sequential interpreter run.

## Verification

- `quality/roadmap/evidence/ISA-04/floating_atomic.log` — 13,497 checks, 0 failures.
  `floating_atomic_main.cpp` gains `a64Exclusive()` and `x86AtomicOrder()`; the previous
  "exclusive requires an intrinsic" line is replaced by positive shape assertions.
  Positive: LDXR/LDAXR/STXR/STLXR at 1/2/4/8 bytes and a `ldxr;add;stxr;cbnz` retry loop.
  Shape assertions: exactly one atomic op at the machine width, zero plain `kLoad`/`kStore`,
  `__atomic_load_n`/`__atomic_store_n` in the emitted C, unknown status after the store.
  Negative: `ldr`/`str`/`mov`, `xchg rax,rbx`, `mov [rdi],rax` and unlocked `add [rdi],1` gain no
  atomic marker; an unused `STXR` status still keeps the store, through `simplifyIr` and emission;
  `LDXP`/`STXP`/`CASP` still report exactly one intrinsic.
  x86: implicit-LOCK `XCHG`, `LOCK ADD` behind an operand-size prefix with 16-bit wrap, and the
  `LOCK ADC`/`CMPXCHG8B` fallbacks whose memory, flags and accumulator pair read back unknown.
- `quality/roadmap/evidence/ISA-04/ctest.log` — 8/8 pass: `native_isa`, `floating_atomic_semantics`,
  `elf64_semantics_{aarch64,x86_64}`, `elf64_reproducibility_{aarch64,x86_64}`, `arm_vfp_semantics`,
  `arm_neon_semantics`.
- `quality/roadmap/evidence/ISA-04/ctest-full.log` — full host suite, serial: 84 of 91 pass. The
  seven failures are all outside this task: `headless_batch` (DEX/APK summary exit code),
  `elf64_production_semantics_x86_64` (`mint_shift_carry` — the concurrent x86 shift-count work in
  `lifter_x86.cpp`; that fixture contains no atomic instruction), `support_matrix_mirror` (the
  `session.cpp` profile table is mid-edit in the worktree; the failures name `native_c`/
  `native_listing` cells and `contract`, none of which this task changed),
  `production_upstream_elf64_{aarch64,x86_64}` (upstream corpus absent locally), and two aborts that
  pass on rerun (`interprocedural_memory_effects`, `production_elf64_corpus` — the latter aborted once
  while a concurrent build replaced `libmint_engine.dylib`).
- `quality/roadmap/evidence/ISA-04/build.log` — target build tail.
- `python3 tools/mint_verify_support_matrix.py` → 48 tuples / 528 cells, and its unit test 4/4 pass.
- `python3 tools/mint_roadmap.py verify` → ledger ok; `python3 -m unittest tools.tests.test_mint_roadmap`
  → 38 tests OK.

Existing coverage reused instead of a parallel harness: the whole diff extends
`app/hosttest/floating_atomic_main.cpp`, the table already holding the LSE, LOCK-arithmetic and
MFENCE cases.

## Limits found on the way

- RISC-V `LR`/`SC` (`lifter_riscv.cpp`, not owned here) have the same missing-effect shape as the A64
  exclusive forms had: destination register and the `SC` success flag stay stale. Raising them needs
  the same treatment; the suite still pins them to intrinsic.
- x86 register-only `XCHG` has no register path at all and lifts to an intrinsic, so `xchg rax,rbx`
  reads as an unmodelled operation rather than two moves. It carries no atomic marker, which is what
  the negative test pins.
- Two files outside this task were broken in the working tree and were fixed in passing to get a
  build: `ir/memory_analysis.cpp` called `complete` without `()` on `MemorySummary::complete()`. The
  `support_matrix_mirror` and `mint_shift_carry` failures above belong to other in-flight tasks and
  should be re-checked once the tree settles.
