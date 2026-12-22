# Semantic suite

Roadmap: QA-06, ISA-01, ISA-03, ISA-05. Map: [`quality/semantic-coverage.json`](../../quality/semantic-coverage.json).

## What decides that a pass is correct

A text snapshot shows that output changed. It does not show whether the output is right. A pass is
accepted when a test runs what the pass produced:

| Kind | Evidence |
| --- | --- |
| `recovered-c` | The decompiled C is compiled under UBSan and run beside its source or an oracle. |
| `executed-ir` | The interpreter runs lifted code and the result is a known answer. |
| `model` | An independent model or a construction with known targets. Supports the other two kinds and never stands alone. |

`python3 tools/mint_check_semantic_coverage.py` fails when a pass file has no `recovered-c` or
`executed-ir` test, when a class of QA-06 loses its test, or when a listed test, file or fixture
function no longer exists. It runs with the contract checks of `quality/levels.json`.

## Source against recovered C

`semantic_differential_test.py` compiles a fixture for AArch64 and x86-64 at `O0`, `O1`, `O2`, `O3`
and `Os`, sets the source prototypes, decompiles every function, and compares results and written
memory with the source over boundary values. The analysed binary is never executed. Its segments are
mapped as plain data, because recovered C reads constants at their image addresses.

- `semantic_differential`: branches, joins, loops, switches, widths, argument exhaustion, spills,
  aliasing, recursion, a loop that starts at the entry, a body below its entry, an unknown call, and a
  code patch with its undo.
- `semantic_differential_fp`: float and double arithmetic, comparisons with NaN, conversions, calls
  with mixed registers, and vectorized loops.

An incomplete report is accepted only when `ALLOWED_PARTIAL` names the function, the build and the
reason the report states. An entry that no longer applies fails the test.

## Compiling a report

[`docs/user/mint_pseudo_c.h`](../user/mint_pseudo_c.h) defines every `op_*` helper whose meaning is
known. Values are bit patterns, so a recovered `float` local is declared as `uint32_t` with a
comment. `op_undefined` and the unmapped-ABI names have no definition on purpose.

## Floating point and vectors

| Area | Modelled | Not modelled |
| --- | --- | --- |
| Lanes | integer lane arithmetic, comparisons, shifts, widening, narrowing and permutations; float and double lanes one by one | saturating AArch64 forms, polynomial and half-precision forms, interleaved structure loads |
| NaN | unordered comparisons, minimum and maximum selection | the bits of a NaN result |
| Zeros | the sign of zero in arithmetic, `fmin`, `fmax`, `minss`, `maxss` | |
| Rounding | round to nearest, the modes named by an instruction (`frint*`, `fcvt*`, `round*`), fixed point, one rounding for fused operations | a rounding mode the program sets; `rint`-style instructions assume the default |
| Status | | exception flags and traps |

An instruction outside the first column stays visible as an intrinsic, and the report is partial. The
interpreter returns unknown for a floating-point result unless the caller asserts the default
environment. FPCR, FPSR, MXCSR and x87 control accesses stay explicit and end that assumption. RISC-V `frm`
and `fflags` and the ARM FPSCR condition flags are modelled registers.

## Lifted code against its source

`machine_execution` compiles the same two fixtures for all seven modes and big-endian AArch64 at `O0` and `O2`, runs the lifted
IR in the interpreter and compares results and memory with the host build of the source. A wrong value
fails the test, and so does a drop below the recorded number of equal functions. A function is left out
only for a call, an unmodelled instruction or an x87 result, and the output says which.

Big-endian AArch64 runs the same way. The vector then keeps the value of each buffer element and reverses its
bytes. A function that views one buffer at two widths is left out, because its C result depends on the byte
order as well.

## Instruction inventory

`isa_inventory` disassembles compiler output (both fixtures, atomics, the call corpus and Lua) and writes one
row per mode and mnemonic. [`quality/isa-inventory.json`](../../quality/isa-inventory.json) keeps six
separate stages per family: decoded, lifted, accepted by the optimizer, executed by the interpreter, rebuilt
by the assembler, and verified. Verified means that the instruction ran in a function whose result was
equal in `machine_execution`. The same run measures operand widths, flags read or written, and results that
overlap a source. Where that shows nothing, the file names a test or states why the aspect does not apply.

A mnemonic that loses a stage, or belongs to no family, fails the test. After an intended change, run
`isa_inventory_test.py` with the arguments ctest prints and add `--update`.

Not supported, always an explicit intrinsic:

| Mode | Instructions |
| --- | --- |
| ARM, Thumb | exclusive accesses, `clrex`, `dmb`; NEON floating-point vector arithmetic, which flushes subnormals; `vnmls` in some forms |
| RISC-V | the V extension and `vlenb`; `lr`, `sc`; integer to float conversions with a fixed rounding mode other than nearest |
| x86 | x87 |
