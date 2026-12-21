# CORE-04 — optimization soundness audit

Task: verify every optimization (widths, sign/zero extension, overflow, shifts, division traps, flags,
uninitialized values, volatile/atomic/unknown memory, calls). Incomplete facts must not justify load
folding, store elimination or a read-only claim.

Revision: working tree on top of `4dcfdf3` (shared with the CORE-03/05/06 wave).

## What changed

| File | Change |
| --- | --- |
| `app/src/main/cpp/mint/ir/ir_simplify.cpp` | Shift folding reduces the count modulo the destination bit width instead of returning 0 at or above it. |
| `app/src/main/cpp/mint/interp/executor.cpp` | `kShl`/`kShrU`/`kShrS` reduce the count modulo the destination width (was `& 63` regardless of width). Wide signed `INT_MIN / -1` guard now compares against `numeric_limits<__int128>::min()`; it previously compared a signed dividend against `+2^127` and never fired. |
| `app/src/main/cpp/mint/decompile/expr_builder.cpp` | Emitted shift C masks the count to the destination width (removes host UB). `divu`/`divs`/`remu`/`rems` and the four wide forms are emitted inline with explicit sign extension instead of the never-defined `op_div*` helpers; the wide forms concatenate in `unsigned __int128` and sign-extend by subtracting `2^bits`. |
| `app/hosttest/optimization_soundness_main.cpp` | New suite: 354 executed cases + 18 trap cases, raw-vs-transformed differential, oracle comparison, memory-barrier negative fixtures. |
| `app/hosttest/optimization_soundness_c_test.cmake` | Compiles the recorded C with `-fsanitize=undefined -fno-sanitize-recover=undefined -Wall -Wextra` and executes it. |
| `app/hosttest/CMakeLists.txt` | `mint_tool(mint_optimization_soundness_test …)` and `add_test(NAME optimization_soundness_c …)` with `LABELS prod006`, `TIMEOUT 180`. |
| `docs/production/optimization-soundness.md` | Audit table, machine-semantics policy, contracts, limits. |

## Defects found and fixed

1. **Shift count not reduced before the C shift.** A narrow destination with a count at or above its
   width emitted `((uint32_t)a) << b` with `b ≥ 32`, which is undefined for the host, and the folder,
   the interpreter and the emitter disagreed about the result. Reproduced with a probe: width 1,
   count 33, `a = 1` — folder and interpreter produced 0, the hardware C produced 2.
2. **Division emitted an undefined helper.** `op_divs`, `op_divu`, `op_rems`, `op_remu`,
   `op_divwide*` had no definition anywhere in the repository, so emitted C containing any division did
   not compile — and every x86 `div`/`idiv` lifts to the wide form. Confirmed by probe and by
   `grep -rn "op_div"`.
3. **Wide signed division overflow guard never fired.** The guard compared a signed `__int128`
   dividend against `+(1 << 127)`; `INT_MIN / -1` therefore ran through C's UB instead of returning
   unknown. UBSan reported it during the first C run (`negation of 0x8000… cannot be represented`).

## Verification

Narrow target, from `build/hosttest`:

```
$ ./mint_optimization_soundness_test /tmp/opt-cases.c
3702 checks, 354 oracle cases, 18 trapping cases, 354 compiled cases
$ echo $?
0
```

Sanitized compile + execute of the 354 recorded cases:

```
$ ctest -R optimization_soundness --output-on-failure
1/1 Test #49: optimization_soundness_c .........   Passed    0.59 sec
100% tests passed out of 1
```

Negative control for the shift change: reverting only the mask in `ExprBuilder::operation`
(`maskedCount` → `b`) and rebuilding makes `optimization_soundness_c` fail; restoring it passes again.

Affected suites:

```
$ ctest -R 'ssa_opaque_join|native_isa|floating_atomic_semantics|control_flow_ast|memory_phi_semantics|interprocedural|tail_call'
100% tests passed out of 15
```

`native_isa` still expects 0 for the ARM `lsl r0, r0, r1` fixture with `r1 = 33`: the ARM32 lifter
guards the raw shift with an explicit `select(count >= 32, 0, …)`, so the interpreter's new masking
does not change the result and the expectation did not have to move.

ELF64 semantic suites (emitted C compiled and run under UBSan over 72 value/count pairs per target):

```
$ ctest -R 'elf64_semantics|elf64_production_semantics|elf64_reproducibility'
100% tests passed out of 6
```

The first attempt at that group failed `elf64_reproducibility_x86_64` with
`FileNotFoundError`/dyld "library not loaded"; it reproduced in isolation and cleared after rebuilding
`mint_headless`. Cause: a concurrent worker relinked `libmint_engine.dylib` under the running test, not
a code regression.

## Narrow x86 shift regression from the phase B review

The earlier raw MintIR suite verified agreement among MintIR consumers. It did
not exercise the mapping from a byte or word x86 instruction to that IR. The
review found that Mint applied the x86 five-bit count mask, then the narrower
MintIR result masked it again. The new ELF64 fixture reproduces the error on
the pre-fix tool: `shl AL, 8 with AL=1 must yield 0, got ['1']`.

The lifter now zero-extends a narrow SHL/SAL or SHR operand to 32 bits,
sign-extends a narrow SAR operand, shifts at that width, and truncates before
writing the destination and computing its flags. The five-bit architectural
count survives all MintIR consumers. The count, result-width flag update and
partial fallback for unmodeled live CF/OF still go through the normal x86
lifter. [Intel SAL/SAR/SHL/SHR instruction reference](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf#page=1890)

The regression models one-bit operations directly at the instruction's
operand width. It covers sign extension, unaffected EAX bits, all effective
count values, wrap to zero, the incoming ZF on a zero count, and the
immediate audit case. The ELF is analyzed as bytes. Mint's emitted C runs
with UBSan. A separately authored x86-64 program, run through local CPU
translation, independently confirmed the oracle's 3,420 shift results and
570 branch results.

The updated ELF64 x86-64 suite passed with the headless tool built under ASan
and UBSan. The emitted C matched all 3,420 narrow shift results, all 570 narrow
shift branch results and the immediate audit case. The suite also passed its
existing width, logical shift, memory, control-flow and fallback checks.

The ASan/UBSan host build passed the full targeted group in 28.32 seconds.

```sh
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    ctest --test-dir build/hosttest --output-on-failure --no-tests=error -j4 \
    -R '^(elf64_(semantics|production_semantics|reproducibility)_(aarch64|x86_64)|optimization_soundness_c|ssa_opaque_join)$'
# 100% tests passed out of 8
```

## Acceptance mapping

| Acceptance bullet | Where |
| --- | --- |
| Negative fixtures: stale facts lost after unknown call/store/alias, independent facts kept | `barriers()` (indirect call, intrinsic, atomic store), `narrowOverlap()` (visible partial overlap) |
| Differential/property tests: raw IR, transformed IR and executed controlled fixtures; not a second mode of the same lifter | `differential()` — raw execution is the oracle for the transforms, a hand-computed masked value is the oracle for raw |
| Machine semantics for undefined/implementation-defined source behaviour; no accidental host UB | shift-count masking in three places, division trap contract, `-fno-sanitize-recover=undefined` |
| No silent behaviour change in the production contract | inline division plus trap cases excluded from the equivalence run with a stated reason; limits below |

## Limits

- The wide-divide quotient that does not fit the destination is truncated, not faulted. x86 raises
  #DE there.
- `rotl`/`rotr`, clz/ctz, the multiply-high pair and the ABI storage helpers remain named helpers with
  no repository definition; only division/remainder were moved inline.
- Atomic loads may be proven from a preceding plain store and ordering strength is not an IR field
  (ISA-04 gap). Atomic RMW of any width is a full barrier.
- x86 `div`/`idiv` are covered through their IR opcodes, not through lifted x86 bytes.
- No device run; host only.

## Wider sanity run (outside the requested list)

One parallel batch of seven suites failed four `scope04_macho*` corpus tests and timed out
`native_compiler_corpus`; all five pass when re-run in isolation, so the cause is machine contention
from the concurrent wave, not this change. `native_compiler_corpus` also timed out once while a second
copy of itself was running alongside it and passed twice in a row alone (20.93 s, 29.93 s):

```
$ ctest -R 'scope04_macho'      -> 100% tests passed out of 4   (80.17 s)
$ ctest -R 'native_compiler_corpus' -> 1/1 Passed twice alone (20.09 s, 20.93 s, 29.93 s);
                                     only the batch and the doubled instance hit the 300 s TIMEOUT
$ ./mint_assembler_test         -> assembler: 496 checks passed
$ ctest -R 'types$'             -> 1/1 Passed
```
