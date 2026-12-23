# Call-input binding contract

Roadmap: ABI-02. Source: `app/src/main/cpp/mint/analysis/interprocedural_prototypes.cpp`,
`app/src/main/cpp/mint/analysis/abi_model.cpp`.
Suites: `interprocedural_prototypes`, `signature_inference`, `aapcs_aggregate_storage`.

Binding is the statement "this call passes parameter *n* of that callee". It is the weakest link in
every downstream type, pseudo-C and tail-call decision, so it is allowed to fail open: an unproven
position is reported as unproven instead of being filled with whatever the register happens to hold.

## Proof obligation

A call input binds a callee parameter only when all three agree with the declared convention:

| Part | Proof |
| --- | --- |
| Storage | The value lives in exactly the register the convention assigns to that position, or in a store into exactly that displacement from the stack pointer at the call. |
| Value | A definition reaches the call on the audited path. A call clobber nobody can size, an intrinsic and an unrepresentable write are values without proof. |
| Width | The proven width equals the slot width, or the parameter itself only demands as many bytes as the value supplies (a byte argument). |

Both halves read the same slot table (`abiArgumentSlots`), so a proof cannot be checked against a
register the placement never uses. `AbiSlotLayout` is that table: register byte offsets for register
positions, floating-point registers after them, and callee entry SP offsets (return address and Windows shadow space included) for stack positions.

## Reported states

`PrototypeBindingState` is reported per call argument and per callee position:

- `kNoBinding` — no call input mentions the position.
- `kUnproven` — something reaches the slot, but a part of the obligation is missing. The reason string
  names the missing part.
- `kProven` — all three parts agree.

An unproven input keeps its ABI position but neither widens the callee parameter nor constrains the
caller's own signature. A single unproven input therefore holds its callee position at `kUnproven`
even when other callers proved it.

## What stays unproven, on purpose

- **Register number alone.** A preceding call clobbers `x0`/`rdi`, so the next call's `x0` holds a value
  whose width nothing established. The position matches; the binding does not.
- **Width mismatch.** A 32-bit write in a 64-bit slot with a 64-bit parameter. The upper bytes are
  simply not written.
- **Neighbouring storage.** A store at `SP+16` is not the `SP+8` argument.
- **Stack slots that a path leaves open.** Every path since the last call must store the slot. An earlier
  callee owns the same area, so a store before another call is not proof.
- **The caller's own argument area.** A store above the entry stack pointer changes an incoming argument; it
  passes nothing.
- **Unsupported input.** A touched slot with no SSA definition (the intrinsic barrier) is unproven
  rather than attributed to the nearest earlier write.

## Fallbacks

- An untouched slot is proven: the caller's own register still holds what the ABI handed it, so the
  position is real even before a definition exists for it.
- Only register slots and a bounded tail of eight stack positions are published. A parameter beyond
  that bound is absent, not guessed.
- PE32+ x64 images use the `windows64` registers, stack offsets and preserved registers for inference,
  undeclared calls and call clobbers. PE ARM64 has no inference.
- A body that saves its unnamed argument registers is reported as variadic. Its unnamed and stack arguments
  are never listed.

## What inference reports without a declaration

Roadmap: ABI-03. Suite: `signature_inference`.

| Evidence | Source |
| --- | --- |
| Integer and floating-point register parameter | The body needs bits of the entry value. The width is the number of low bytes that can change an effect, a result or a condition, not the width of the instruction that reads them. |
| Stack parameter | The body loads the slot before anything writes it and does not keep its address. |
| Parameter through a spill | The memory analysis proves which store the reload reads. A register that is only saved is not a parameter. |
| Parameter that passes through | A callee parameter with evidence of its own, bound to an unchanged entry register or to the value of one path. |
| Result width | The definition that reaches the return, marked as possible leftover data until an analyzed caller reads it. |
| Floating-point result, second result register | Only a caller that reads the register after the call. |
| Result through memory | On AArch64 the entry `x8` is used as an address. Elsewhere the hidden pointer is the first pointer parameter. |

Callers never widen a parameter: the bytes above the declared type are unspecified and callers disagree about
them. Register copies that SSA removes still count as writes of the register.

`signature_inference` compiles 29 functions for 9 targets at four levels: exhausted registers, spills, phis,
two callers with different widths, homogeneous and hidden-result structures, a variadic body. Every reported
position, width and result is checked against the storage of the declared types. No position is invented. With
optimization it finds 81 to 83 of 84 positions on AArch64 and x86-64, 86 to 96 of 103 on 32-bit x86 and ARM.

Limits. Only the first eight stack slots are listed. A struct in registers appears as its registers, a double in
two 32-bit slots as two slots. Hard-float ARM registers are not inferred. On conventions that pass every
unnamed argument on the stack, a `va_arg` that the compiler folded to a fixed slot looks like a parameter. An
x87 result is not seen. A parameter the body ignores is not found.

## Calls to a function without a declaration

Roadmap: ABI-03. Source: `analysis/call_signatures.cpp`, `ir/call_arguments.cpp`, `ssa/path_conditions.cpp`.
Suites: `call_signatures`, `call_arguments`.

A machine call does not name its arguments, and an argument register can hold a leftover. Pseudo-C shows an
argument only when one of these proves it:

| Proof | Rule |
| --- | --- |
| The callee uses it | Its code needs the register or loads the stack word. A register it only passes on is followed through at most 64 functions. A register it can leave alone where its result lies counts when the caller reads that result. |
| A library contract counts it | The contract says how many arguments there are and which of them are floating-point. |
| It was written for this call | Nothing but the call can read the value, and compilers do not compute what nobody uses. A copy left by the register allocator counts only if the callee reads it. The second half of a product, an updated address or a flag does not count. |

Registers are filled in order, so a register below a proven one is an argument as well. Paths may put the value
there with different instructions; the argument is then the joined value. A register that an earlier call
overwrote on some path is no argument at the end of the list, and nothing is assumed to be passed behind it.

The call is written through a cast with this signature. Its types are storage: words, `float` and `double`. The
order of integer and floating-point arguments is not known. The report says where each signature comes from:

| Reason | Meaning |
| --- | --- |
| `Call signature is inferred from the code of the callee` | The callee was analyzed. A parameter it never uses can be missing. |
| `Call signature comes from a library contract, which has no types` | The number of arguments is right. |
| `Call signature is unverified` | Nothing is known about the callee. Only what is written for the call is shown. |
| `Indirect call signature is unknown` | The same for a call through a pointer. |
| `A call can have more arguments than are shown` | Something else can be an argument too, but it is not proven or has no place in the list. |

A call of a variadic function shows the named arguments and what was written for it. The conversions of a literal
format say how many unnamed arguments there are; the last reason appears only when some are missing.

On 32-bit x86 the compiler chooses the registers of a function that only its own file calls. Mint knows two such
conventions, `clang-local32` and `gcc-local32`, and applies them only to functions of the image. A prototype can
name them too: `@clang-local32 uint32_t(uint32_t a, uint32_t b)`.

Only announced, never shown:

- floating-point arguments on hard-float ARM, where one register holds several, and vector arguments;
- a floating-point parameter that comes back in its own register, because its width is unknown;
- unnamed arguments whose value has another reader, or that lie on the stack.

A parameter that is only handed back is missed without a note when the caller itself only returns the result or
passes it straight on. The second register of a 64-bit result on a 32-bit target is not followed.

`call_arguments` compiles 28 callees and 28 callers for 9 targets at four levels. The shape of each call is
compared with the source. On AArch64 and x86-64 the recovered callers also run against the original callees, so a
lost, moved or invented argument changes a result. On 2026-12-23 the signatures were also compared with the debug
data of 27 builds of Lua and googletest for six instruction sets. Of 82 651 calls with a fixed argument list, 82 299
show exactly the declared arguments, 350 show fewer and 2 show one more. The missing ones are parameters that the
callee never uses, or belong to callees whose body is not known.

## Effect on output

`Session::interproceduralText` prints `[proven binding]`, `[unproven binding]` or `[no call input]` per
ABI position and, in its call section, the reason a position stayed unproven. Pseudo-C parameters are
unchanged by this task: inference feeds the prototype report, and a binding that used to look complete
now shows its missing proof instead of silently widening a signature.

## Registers around a call

- An argument register that nothing writes between the entry and the call holds the caller's value, so the
  declared parameter is passed on.
- A call argument counts as a use of the value. A call result or a load that only feeds an argument
  register is named before the call, so it is neither dropped nor evaluated again.
- A register that a call may overwrite and that does not hold its result is not an argument of the next
  call.
- Preserved registers: AArch64 `x19`-`x28`; x86-64 System V `rbx`, `rbp`, `r12`-`r15`; Windows x64 also
  `rsi`, `rdi`, `xmm6`-`xmm15`; ARM `r4`-`r11` and `d8`-`d15`; RISC-V `s0`-`s11` and `fs0`-`fs11`. RISC-V code
  built without the D extension may lose `fs0`-`fs11` in a call, but then it does not read them afterwards.
- AAPCS64 keeps the low 64 bits of `v8` to `v15`. Mint keeps the whole register, because conforming code
  does not read the upper halves after a call.
- A statement or result that reads a register the call may overwrite makes the report partial.

## Prototype and type edits

Roadmap: ABI-05. Suites: `prototype_edit`, `interprocedural_prototypes`, `invalidation`.

- An accepted prototype or type edit, undo or redo rebuilds every dependent call site, signature and ABI
  report. The result equals an independent full analysis of the same project.
- A prototype whose convention or types the target cannot map is refused. The project and all views stay
  as they were.
- A type edit that would make a currently mappable explicit prototype unmappable is refused and names the
  function. Replace the prototype first, or in the same batch before the type record.
- A persisted project may still hold an unmappable declaration. It is kept as written, never replaced by
  the default convention: calls render as `op_unmapped_abi_call(target)`, their result and the function's
  own return value are `op_undefined()`, and the report is partial. Such a declaration does not block type
  edits, because one of them may repair it.
- A declaration is evidence about the default result register only when it returns there.

## Transfers that leave a function

- **Calls that do not return.** `deriveNoReturn` starts by assuming that no body has a normal exit
  and removes every body that can reach a return, an unknown transfer or the end of its code. Imports
  count only by exact name behind a PLT stub (`noReturnImportPrototype`). Discovery stops after such an
  import; for a body the IR block ends at the call. The fact is derived after each analysis, so a patch
  to the callee changes its callers.
- **Tail branches.** `lowerTailExits` rewrites a direct branch to a known entry as call and return on
  AArch64, ARM, Thumb, RISC-V, x86-64 and 32-bit x86. The stack pointer must equal its entry value on every
  path. Where a register holds the return address, it must be the entry value or a word reloaded from this
  frame. The content of that word is trusted to the ABI, as it is for `ret`. A conditional branch gets its own
  block. If both prototypes are declared and the machine state is proved, `kTailCall` keeps its stronger contract.
  In a PE file a direct jump to an import thunk (`jmp [slot]`) ends the function as a jump to a PLT stub does. A
  jump through the slot itself (`jmp *[slot]`) is indirect and stays unproven.
- **Callees that remove their arguments.** On 32-bit x86 a function can end with `ret n`.
  `deriveRemovedArguments` reads `n` from every return; a jump to another function counts as the return of that
  function, and returns that disagree prove nothing. `addCalleeCleanup` moves the stack pointer up behind each
  direct call to such a function; behind a protected call that is in the next block, because a landing pad starts
  with the frame of the call. Indirect calls and imports are not corrected: a `stdcall` import (WinAPI) still
  needs manual care, even with a declared `stdcall32` prototype.
- **Results that are passed on.** A function can return the result of its last call without naming the result
  register. If its prototype declares a result, that register is followed all the same.
- **Interior pointers.** A relocation that points strictly inside one `.eh_frame` range is a label, not
  a function, unless a symbol or a direct call also names it.

Tests: `compiler_idioms` (seven targets, a patched `ret n`, undo, reopen), `callee_cleanup`, `memory_trace`,
`invalidation` (a callee stops returning, undo, reopen), `semantic_differential`.

## Storage of declared types

Roadmap: ABI-01. Suites: `abi_matrix`, `analysis_depth`, `aapcs_aggregate_storage`, `riscv_abi`.

`abi_matrix` compiles one function per combination of a tested type (10 scalars, 24 aggregates), 23 mixes
of preceding integer and floating arguments, and returned argument. Mint's ABI model places the arguments,
the interpreter runs the lifted body, and the returned object and the preserved registers are compared.
Undefined bits hold noise. It covers `-O0` and `-O2` of every convention below.

| Convention | Declared types | Without a declaration |
| --- | --- | --- |
| `aapcs64` (little and big endian) | scalars, HFAs, aggregates in registers, on the stack and by reference, `x8` result | `x0`-`x7`, `v0`-`v7`, result in `x0` |
| `sysv64` | scalars, INTEGER/SSE eightbytes including arrays, MEMORY class, hidden result | `rdi`...`r9`, `xmm0`-`xmm7`, result in `rax` |
| `windows64` | scalars, 1/2/4/8-byte aggregates, by-reference aggregates, shadow space | `rcx`, `rdx`, `r8`, `r9`, `xmm0`-`xmm3`, result in `rax` |
| `cdecl32`, `stdcall32` | scalars and aggregates on the stack, hidden result; an x87 result is refused | stack words the callee loads |
| `clang-local32`, `gcc-local32` | scalars in `ecx`, `edx` or `eax`, `edx`, `ecx` and in `xmm0`-`xmm2` | the same, for functions of the image |
| `aapcs32` | scalars, aligned pairs, aggregates split between registers and stack | `r0`-`r3`, result in `r0` |
| `aapcs32-vfp` | as above, with `f32`, `f64` and aggregates of up to four of them in `s0`-`s15` | `r0`-`r3`, result in `r0`; `s0`-`s15` are only announced |
| `riscv32`, `riscv64`, `f` and `d` variants | scalars, mixed aggregates, NaN boxing, split pairs | `a0`-`a7`, result in `a0` |

An ELF header that declares its float convention (RISC-V flags, ARM EABI5 hard float) selects the
convention for declarations that name none. Types use natural alignment, so a 32-bit x86 Linux structure
with a `double` after a smaller field needs explicit offsets. Vector types, half precision, `long double`
and RISC-V E/Q are refused.

## Arguments of a call and of a tail call

- **Every path counts.** A call argument is the value that reaches its register on all paths to the call. When
  the paths disagree, the register becomes an explicit operand before SSA, so a phi joins the values. If one of
  them is unknown, the argument is `op_undefined()` and the report is partial: `Call argument N could not be
  bound`. The same happens when the only value is a register that the caller's declaration does not pass.
- **Stack parameters live in memory.** A declared stack parameter that is written, passed by address or read in
  pieces is stored into its slot at the function entry, as the caller did.
- **Tail calls.** A proven tail exit becomes a call and a return when the callee leaves its result where the
  caller returns it, both use the same convention and hidden result, and the callee needs no more stack for
  arguments than the caller received. The return address is popped before the call, so stack arguments are where
  any call has them. Indirect tail calls stay unproven.

`semantic_differential` and `semantic_differential_fp` compile these shapes for AArch64 and x86-64 at five levels
and compare the recovered C with the source.
