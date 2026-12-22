# ABI-01 — argument and result storage

Outcome: the ABI model agrees with the code Clang emits for every declared type, position and convention
that Mint accepts.

`abi_matrix` compiles one function per combination of 34 types and 23 mixes of preceding arguments. The ABI
model places the arguments, the interpreter runs the lifted body, and the returned object and the preserved
registers are compared. Undefined bits hold noise. 14 convention and mode pairs, `-O0` and `-O2`, 1 700
probes each: no difference.

Refused probes are counted exactly: x87 results (658 per `cdecl32`/`stdcall32` build) and functions that
Clang turned into a `memcpy` call at `-O0` (64 or fewer).

Defects found and fixed:

- System V structures with an array member were placed in memory instead of registers.
- Hard-float ARM images silently used the soft-float convention. `aapcs32-vfp` is implemented, including gap
  filling, and is selected by the ELF flag.
- x64 Windows functions without a declaration used System V registers in pseudo-C and as call clobbers.
- ARM `d8`-`d15` were treated as overwritten by a call.
- A call result that stays in the argument register of the next call was dropped and the call repeated.

What a declaration gives and what inference gives is in `docs/production/abi-binding-contract.md`.

Limits: Clang only. PE ARM64, vector types, half precision, `long double` and RISC-V E/Q are refused.
Reviewed only by the author.
