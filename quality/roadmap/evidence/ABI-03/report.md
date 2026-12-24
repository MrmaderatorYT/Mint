# ABI-03 — signatures without a declaration

Outcome: inference covers stack arguments, scalar floating-point arguments and results, the second result
register, the AArch64 indirect result, spilled and passed-through values, and it recognizes variadic bodies.
What it reports agrees with the source on every tested target.

`signature_inference` compiles 29 functions with known signatures for AArch64 (both byte orders), x86-64, x86-32,
ARM, Thumb, RISC-V 64 and 32 and x64 Windows at `-O0`, `-O1`, `-O2`, `-Os`. The cases have exhausted registers,
spills, phis, callers that disagree about a width, structures in registers and in memory, and a variadic body.
Each reported position, width and result is compared with the storage of the declared types.

Result: no invented position, width or result in 36 builds. Found with optimization, of all declared positions:
AArch64 83 of 84, x86-64 81 of 83, x64 Windows 80 of 81, RISC-V 76-78 of 84, ARM 93-96 of 103, x86-32 86 of 103.
The test fails when a build finds less than recorded.

Defects of the previous inference, found by these builds and fixed:

- SSA removes register copies, and the inference took the register for unchanged. A constant argument then
  appeared as a parameter of the caller.
- Two definitions on two paths were missed for the same reason: a call argument has no phi.
- A stack argument was measured from the entry stack pointer of the caller, not from the stack pointer at the
  call. A store into the caller's own argument could count as proof. A unit test had asserted this; it is
  corrected and has the opposite case beside it.
- An untouched result register counted as a use of the first parameter.
- A 64-bit address computation on a 32-bit value widened the parameter to 64 bits.
- Callers widened parameters with bytes the ABI leaves unspecified.

Limits: `docs/production/abi-binding-contract.md`, "What inference reports without a declaration". Clang only.
Reviewed only by the author.

Since 2026-12-23 the calls in pseudo-C are shown with inferred signatures too (BLK-11). The rules and the comparison
with debug data are in the same document, "Calls to a function without a declaration"; the tests are
`call_signatures` and `call_arguments`. Function headers do not follow these signatures yet (BLK-16).

Since 2026-12-24 the result in a function header follows the code as well (BLK-20): nothing, a word, or a
floating-point value. The rules are in the same document, "Result of a function without a declaration"; the test is
`function_results`. The parameters in a header still come from the older analysis.
