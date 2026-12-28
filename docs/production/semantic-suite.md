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
| x87 | loads, stores, arithmetic, comparisons, the register stack and the control word with their 80 bits; every result is rounded once, as the processor does | the values of `fsin`, `fcos`, `fyl2x`, `fprem`, `fscale` and their kin, which are unknown but leave the register stack right; `fldenv`, `fnstenv`, `fnsave`, `frstor`, `fbld`, `fbstp` |
| Rounding | round to nearest, the modes named by an instruction (`frint*`, `fcvt*`, `round*`), fixed point, one rounding for fused operations | a rounding mode the program sets; `rint`-style instructions assume the default |
| Status | | exception flags and traps |

An instruction outside the first column stays visible as an intrinsic, and the report is partial. The
interpreter returns unknown for a floating-point result unless the caller asserts the default
environment. FPCR, FPSR, MXCSR and x87 control accesses stay explicit and end that assumption. RISC-V `frm`
and `fflags` and the ARM FPSCR condition flags are modelled registers.

A RISC-V instruction asks `frm` how to round. In the text of a function that does not write `frm` this is round to
nearest, also behind a call. C says (C11, 7.6) that a function is called with the default modes and leaves the modes of
its caller alone, unless its documentation says otherwise. A function that writes `frm` keeps the question behind it.

## The registers of the x87

Sources: `ir/lifter_x87.cpp`, `interp/float80.cpp`, `reduceX87` in `ssa/ssa_reduce.cpp`. Suites: `x86_instructions`,
`float80_arithmetic`, `expression_reduction`, `machine_execution`, `function_results`.

32-bit x86 code calculates in a stack of eight registers with 80 bits each. The lifter keeps a register as ten bytes and
follows which one is the top. Pseudo-C shows less of it: a `double` that is loaded and stored again is a copy of eight
bytes, and two of them are compared as 64-bit numbers. Calculations keep their 80 bits, as in `op_fadd80`. Rounding first
to 64 digits and then to 53 does not always give the same number as rounding once.

What the text takes for granted:

- A function starts with rounding to the nearest number and with all 64 digits, as on Linux. Windows starts programs with
  53 digits, so there the last digit of a longer calculation can differ from the text.
- A signalling NaN that goes through a register becomes a quiet one. The text shows a plain copy.
- A function that sets another rounding says so: `The function sets another rounding of the x87 here, and calculations are
  shown with the usual one`. The usual conversion to an integer, which sets rounding towards zero for one instruction, is
  shown as a conversion.

`x86_instructions` runs every instruction of its list on the processor, in the interpreter and as recovered C, and
compares all results. On a Mac with an Apple processor Rosetta takes the place of the processor. It rounds a few results
of `fsqrt` and `fdiv` wrongly in the last digit, so `float80_arithmetic` compares the arithmetic with exact numbers.

## The other x86 instructions

Sources: `ir/lifter_x86.cpp`, `ir/lifter_x86_rest.cpp`. Suites: `x86_instructions`, `native_isa`,
`floating_atomic_semantics`, `computed_transfers`, `isa_inventory`.

The list of `x86_instructions` holds one or more cases for each instruction that has no plain arithmetic: frames, string
instructions, flags as a word, bit strings, rotates through the carry, counted jumps, wide exchanges, BMI, and the
vector instructions of SSE to SSE4.2. Every case runs on the processor, in the interpreter and as recovered C, from
32-bit and from 64-bit code. An instruction that the processor does not know is left out, and the output says so.

- A string instruction with `rep` is a loop of one step. The test in front of it is left out when the same block puts
  a number other than zero into the counter.
- The direction flag is clear when a function starts and behind a call. Behind `std` the steps go down. Where two ways
  disagree, the text asks the flag.
- `pushf` stores the flags of the program. The bits that belong to the system are unknown.
- `lock cmpxchg8b` is one atomic operation on eight bytes. `cmpxchg16b` is modelled only without `lock`, because the IR has
  no atomic operation on 16 bytes.
- `prefetch` leaves nothing in the text, and `movnti` and its kin are plain stores.
- A 32-bit `cmpxchg` in 64-bit code preserves the upper half of the register it leaves alone. The six cases marked
  `real` cover a register, the accumulator itself, memory with and without `lock` and both forms of `cmpxchg8b`.
  `x86_cmpxchg` checks all 225 input rows against a portable reference in the interpreter and as recovered C.
  On native x86-64 it also compares the processor's output. The x86-64 merge check sets
  `MINT_X86_REQUIRE_NATIVE=1` so translation or an empty selection fails the check. The report is in
  `x86-cmpxchg.log` and `x86-cmpxchg.xml` in the CI log directory. To require the same measurement locally, run
  `MINT_X86_REQUIRE_NATIVE=1 ctest --test-dir build/fast -V --no-tests=error -R '^x86_cmpxchg$'` in a corpus build.

## Lifted code against its source

`machine_execution` compiles the same two fixtures for all seven modes and big-endian AArch64 at `O0` and `O2`, runs the lifted
IR in the interpreter and compares results and memory with the host build of the source. A wrong value
fails the test, and so does a drop below the recorded number of equal functions. A function is left out
only for a call or an unmodelled instruction, and the output says which.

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
| x86 | AVX, AVX2, AVX-512 and FMA; MMX; the approximations `rcp*` and `rsqrt*`; AES, SHA, `pclmulqdq`, `crc32`, `pdep`, `pext`; the text comparisons of SSE4.2, `mpsadbw`, `phminposuw`, `maskmovdqu`; `lock` with `adc`, `sbb`, `neg` or `cmpxchg16b`; transactions; `cpuid`, `rdtsc`, `rdrand`, `xgetbv`, `ldmxcsr`, `stmxcsr`; system calls and other instructions for the system; decimal numbers; the x87 instructions that save or load the whole unit; `enter` with a level; 16-bit double shifts by an unknown number |
