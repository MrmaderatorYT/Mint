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
| Floating-point result | The code of the function, by the [rules for results](#result-of-a-function-without-a-declaration), or a caller that reads the register after the call. |
| No result | The same rules. The report then says `none, as far as the code shows`. |
| Second result register | A caller that reads the register after the call, or a function that writes it for its caller, by the [rules for results](#result-of-a-function-without-a-declaration). |
| Result through memory | On AArch64 the entry `x8` is used as an address. Elsewhere the hidden pointer is the first pointer parameter. |

Callers never widen a parameter: the bytes above the declared type are unspecified and callers disagree about
them. Register copies that SSA removes still count as writes of the register.

`signature_inference` compiles 29 functions for 9 targets at four levels: exhausted registers, spills, phis,
two callers with different widths, homogeneous and hidden-result structures, a variadic body. Every reported
position, width and result is checked against the storage of the declared types. No position is invented. With
optimization it finds 81 to 83 of 84 positions on AArch64 and x86-64, 86 to 96 of 103 on 32-bit x86 and ARM.

Limits. Only the first eight stack slots are listed. A struct in registers appears as its registers, a double in
two 32-bit slots as two slots. Hard-float ARM registers are not inferred. On conventions that pass every
unnamed argument on the stack, a `va_arg` that the compiler folded to a fixed slot looks like a parameter. A
parameter the body ignores is not found.

## Calls to a function without a declaration

Roadmap: ABI-03. Source: `analysis/call_signatures.cpp`, `ir/call_arguments.cpp`, `ssa/path_conditions.cpp`.
Suites: `call_signatures`, `call_arguments`, `jump_arguments`, `number_registers`.

A machine call does not name its arguments, and an argument register can hold a leftover. Pseudo-C shows an
argument only when one of these proves it:

| Proof | Rule |
| --- | --- |
| The callee uses it | Its code needs the register or loads the stack word. A register it only passes on is followed through at most 64 functions, and so are the stack words that it leaves to a function it jumps to. A register it can leave alone where its result lies counts when the caller reads that result. A push alone is only room on the stack; it counts when the word is still there behind a call and is loaded again. |
| A library contract counts it | The contract says how many arguments there are and which of them are floating-point. |
| The callee takes it off the stack | On 32-bit x86 for Windows a callee such as a WinAPI function removes its arguments itself. Once the number of bytes is proven, see [callees that remove their arguments](#transfers-that-leave-a-function), each word of them is an argument. A function that jumps to such a callee has these arguments, too. |
| A literal format names it | The last named argument of the call is a text with conversions, see below. |
| It was written for this call | Nothing but the call can read the value, and compilers do not compute what nobody uses. A copy left by the register allocator counts only if the callee reads it. The second half of a product, an updated address or a flag does not count. An instruction that loads several values counts for each of them. A `pop` does not, because it can load a register only to free the stack; one that loads two argument registers and nothing else does. |

Registers are filled in order, so a register below a proven one is an argument as well. Paths may put the value
there with different instructions; the argument is then the joined value. A register that an earlier call
overwrote on some path is no argument at the end of the list, and nothing is assumed to be passed behind it.

A compiler does not set an argument that the code of the callee never reads. When a call leaves something in that
register on one of the ways, and that is no result of it, the text says `op_undefined()` for this argument.

The call is written through a cast with this signature. Its types are storage: words, `float`, `double` and, for a
callee that uses more than eight bytes of a vector register, `__uint128_t`. When a function only hands a
floating-point value on, the width comes from the function that gets it. When nobody knows that one, it is a `double`:
code for x86-64 saves the whole register of any number around a call. The order of integer and floating-point arguments
is not known. The report says where each signature comes from:

| Reason | Meaning |
| --- | --- |
| `Call signature is inferred from the code of the callee` | The callee was analyzed. A parameter it never uses can be missing. |
| `Call signature comes from a library contract, which has no types` | The number of arguments is right. |
| `Call signature is inferred from the bytes that the callee takes off the stack` | The arguments on the stack are complete. The callee can have others in `ecx` and `edx`. |
| `Call signature is unverified` | Nothing is known about the callee. Only what is written for the call is shown. |
| `Indirect call signature is unknown` | The same for a call through a pointer. |
| `A call can have more arguments than are shown` | Something else can be an argument too, but it is not proven or has no place in the list. |

When nobody knows the callee, the last reason also stands at a call that leaves out a value which can be meant for it.
The next argument register then holds one of these:

- a parameter of the caller that never left its register;
- the result of the call in front. What the callee in front returns decides this, where that is known;
- a value that something else reads as well.

A register that an earlier call overwrote, one that came with the function and holds none of its parameters, and the
one with the address of the callee do not count. Where every argument register is shown, a word on the stack that was
written for the call counts. On 32-bit x86 that is each of them.

On ARM and Thumb an unknown call can leave `r1` free to align a 64-bit argument in `r2` and `r3`. The same code can
pass three words in `r1`, `r2` and `r3`, even if `r1` also holds the callee. When only the call site suggests a pair,
the report and the comment at that call say `r1 may be an argument. r2 and r3 may hold one 64-bit argument or two
32-bit arguments`. The displayed pair is one possible interpretation. A declaration or an exact format takes precedence.

A known function can hand a register on to one that nobody knows. A `float` or `double` that was put there for its call,
and that no argument shows, has a line of its own in front of the call, and the last reason stands there, too.

It can also leave the arguments on its stack to one that nobody knows. That happens when it ends with a jump. The last
reason then stands at its calls where the word behind the shown ones was written for the call, or where the caller got that
word itself and leaves it there. A chain of jumps is followed, at most 32 words are counted, and what a jump through a
pointer leads to counts as unknown.

A call of a variadic function shows the named arguments and what was written for it. When the last named argument is a
literal format, its conversions say which others there are, how wide each of them is and which are texts. The call then
shows exactly these, whatever else a register holds. They have the places that the platform gives to unnamed arguments:
RISC-V passes them in integer registers, also a `double`, and Apple's AArch64 passes all of them on the stack.

- The ways to the call can have different formats when all of them ask for the same arguments.
- A text without a conversion is a format only for a library function, such as `printf`, `snprintf` or
  `__android_log_print`. `sscanf` and its relatives get addresses.
- Numbered arguments such as `%1$d`, a `long double`, and conversions that not every library reads the same way are not
  taken apart. Neither is a text of more than 1,000 characters. Then, and when the value of one argument is not known,
  the call shows what was written for it, and the last reason says that some are missing.
- A parameter of the caller that goes on behind a format is a parameter in its header, also when it never left its
  register.

An argument on the stack is the value that the last store in front of the call wrote into its word. Where the ways to
the call store different values, or where something else can have written there, the call reads the stack:
`*(uint32_t*)((uintptr_t)v2_3 + 0)`.

On 32-bit x86 the compiler chooses the registers of a function that only its own file calls. Mint knows two such
conventions, `clang-local32` and `gcc-local32`, and applies them only to functions of the image. A prototype can
name them too: `@clang-local32 uint32_t(uint32_t a, uint32_t b)`.

On 32-bit ARM Clang gives such a function its numbers in `s0` to `s15`, as the hard-float convention does, also when the
file has the soft-float one. Mint applies `aapcs32-vfp` to a function of the image whose code reads one of these
registers before it writes there. One register, `q0` to `q3`, holds up to four numbers. So Mint follows each four bytes
on their own, through copies, the frame and other functions. Two or four of them are one number when an instruction uses
them together. A `float` takes the first place that is free, so one that seems to lie behind a free place is a part of a
wider number.

Only announced, never shown:

- a floating-point parameter that comes back in its own register, because its width is unknown;
- without a literal format, unnamed arguments whose value has another reader or that lie on the stack;
- at a call of a function nobody knows, every value that was not written for this call alone.

A parameter that is only handed back is missed without a note when the caller itself only returns the result or
passes it straight on.

`call_arguments` compiles 46 callees and 47 callers for 9 targets at four levels, and looks at each file also without
its symbols. The shape of each call and of each header is compared with the source. On AArch64 and x86-64 the recovered
callers also run against the original callees, and then against the recovered ones, so a lost, moved or invented
argument changes a result, and so does a header that differs from its calls. Fifteen more callers call functions that nobody
knows, five of them as their last step. Their texts have to announce every argument that they leave out. On 2026-12-23 the signatures were also
compared with the debug data of 27 builds of Lua and googletest for six instruction sets. Of 82 651 calls with a fixed
argument list, 82 299 show exactly the declared arguments, 350 show fewer and 2 show one more. The missing ones are
parameters that the callee never uses, or belong to callees whose body is not known. The eight ARM and Thumb builds
were compared again on 2026-12-27: 43 of 32,490 calls show fewer arguments and none shows more. The 43 leave out
parameters that the callee never uses.

`jump_arguments` compiles 44 functions for ten targets at four levels. Most of them end with a jump to a function of the
file or of another library, or call one that does. Each header and each call has to show the arguments of the source or say
that there can be more, and no text may compute a stack address that it does not read. With declarations for the imports
every header has to be complete, except behind a jump through a pointer and for unnamed arguments.

`number_registers` compiles three sets of 2,560 random functions that hand numbers to each other, for eight targets at
four levels. Each argument, each result and each value at a call has to have the register, the width and the value that
the source and the convention say. A call has to have the result type of the header of its callee, and no text may read a
register that the program does not read.

## Header of a function without a declaration

Roadmap: ABI-03, DECOMP-01. Source: `analysis/call_signatures.cpp`, `decompile/c_emitter.cpp`. Suites:
`call_arguments`, `call_signatures`, `jump_arguments`, `argument_lists`, `local_variables`.

The header names the parameters that the calls of the function show. Both come from the same signature.

- A parameter is named after the place it arrives in: `a_x0`, `a_stack1`, `a_r0_r1`. A name that the user gave to the
  register or the stack word at entry is used instead, and so is the integer type of the stack word. The type of a
  whole register is what its uses say, for example a pointer. Everything else has the type of its storage.
- When something else can be a parameter too, the text says `This function can have more parameters than are shown.`
  One such case is a function that keeps the address of its stack arguments. Code of GCC that aligns the stack pointer,
  such as every 32-bit `main`, keeps that address only to find the old stack pointer again. That does not count.
  Another case is a function that ends with a jump to one that nobody knows. The pieces of a linkage table that lead to
  another library are such functions.
- When only calls can read a value, one of them does, because a compiler does not compute what nobody uses. In
  `return c ? f(a + b) : g(a + b);` the function reads `a` and `b`, although neither call alone proves it. This does not
  hold when all these calls are known and none of them takes the register.
- An atomic instruction reads its address and its values, whether or not anything reads what it returns.
- A stack argument is an expression of its parameter as long as every access to these bytes is known. Otherwise the
  body writes it to memory first and reads it there.
- A variadic function has its named parameters and an ellipsis. Mint recognises it by the registers of the unnamed
  arguments, which it stores where `va_arg` looks for them: the integer ones right in front of the arguments on the
  stack, or the last two vector registers side by side. A place that the function reads again itself is mostly a
  parameter that waits there. On Windows for x64 every function can keep its parameters in the four places that the
  caller reserves for them. There it also has to keep or hand on an address in them, or leave the first one unused.

Limits. A parameter that the function never uses is known only to its callers, and the header leaves it out, unless the
function itself takes its arguments off the stack (`ret 12` on 32-bit x86 means three words). The same
holds for one that the code never touches because it is already where the result goes, as in a function that is a single
`ret`. On 32-bit ARM two words in `r2` and `r3` behind an `r1` that nobody reads look like one of eight bytes. AArch64
code that is compiled without vector registers, as in a kernel, saves only integer registers for unnamed arguments. Such
a list has no ellipsis, only the remark that there can be more parameters.

## Result of a function without a declaration

Roadmap: ABI-03. Source: `analysis/function_result.cpp`, `analysis/kept_registers.cpp`. Suites: `function_results`,
`number_registers`, `unknown_results`, `call_signatures`, `library_contracts`.

A machine return does not say whether there is a result. The header of the pseudo-C, `return` and the `prototypes`
report use one answer. It comes from the last instruction that wrote a result register on each path to a return,
and the first rule that applies decides:

| What the paths leave behind | Shown result |
| --- | --- |
| A value the function computes for the integer register and does not use itself | A word. |
| Such a value in the floating-point result register | `float`, `double` or all 16 bytes. A copy of a whole register is as wide as what else reads that value, or as the result of the call it comes from. A zero has any width. |
| A number there from which the function only computes the value in the integer register, as a loop does that counts | The word. |
| A copy of another register in the integer register, for example `mov x0, x19` | A word. |
| On some path nothing: the last call there returns nothing, or a number in another register, the register holds the number that guards the stack frame, or nobody wrote it | `void`. That nobody wrote it counts where the register cannot hold an argument: always on x86-64, elsewhere in a function that uses no argument register and has no unknown part. |
| A value the function also stores, or uses as an address or a condition, or a constant or a copy that one of its instructions needs in this register | A word, because `void` would hide a result. It can be scratch data. |
| The result of the last call, or of the function it jumps to | What that function returns. It is followed through at most 64 functions, and a call that leads back to the function itself says nothing. Imports answer with their declaration or library contract. A function nobody knows returns a word or a number: when the function reads the number, the word is none. |
| On every path only what the caller had there | `void`. |
| Nothing, because no path leads back to the caller | `void`. A path that ends with such a call says nothing about the result of the other paths. |
| Anything else, code that is not known included | A word. |

A function of the image that has a convention of its own on 32-bit x86 or ARM returns a number in `xmm0` or `s0`,
whatever the convention of the file says. There the first two rules look at both registers.

What a call of an unknown function leaves in a register is as wide as the bits that somebody reads. Clearing a register
with itself (`xorps xmm0, xmm0` or `xor edi, edi`) or filling it (`pcmpeqd xmm0, xmm0`) reads nothing, and neither does
moving the whole register for a number in its lower half. A function that is known to get a `float` reads four bytes. A
call whose result no instruction reads has the result type of the header of its callee, also when the next call could get
what lies in the register. `unknown_results` checks this with 1,204 functions for eight targets at four levels.

A function is asked for its result before the arguments of the calls in it are known, and its own text knows them. In 25
of 41,266 calls in the 14 sample libraries the call therefore still shows another result type than the header.

A library contract knows whether the C declaration returns nothing, a word, eight bytes, a `float` or a `double`.
`library_contracts` compares that with the headers of the NDK and of the macOS SDK.

**A result in two integer registers.** It is shown as `uint64_t` on a 32-bit target and as `__uint128_t` on a 64-bit
one. Two things prove it:

- On every way back the function writes the second register, nobody but the caller can read what it wrote, and the value
  is not one that the machine leaves there by itself. A copy of the first register, the upper half of a product, an
  argument written for a later call and a register that a call behind the write can read do not count. What the last call
  leaves in both registers counts when that call returns such a value. An instruction that loads both words or moves both
  halves of a number counts as well when it also frees the frame (`ldrd r0, r1, [sp], #8`), or when the first half
  reaches its register by a copy.
- A caller reads the second register behind the call, and nothing else can have put a value there.

The call is then one value whose halves go into the two registers, and `return` joins them again.

**Registers that a call leaves alone.** A convention lets a call destroy its scratch registers, but code can rely on
more when it knows the callee. The Windows compilers call the stack check behind the instruction that sets the result.
GCC leaves values in registers that a function of the same file does not write, at `-O2` on its own (`-fipa-ra`); clang
does it when it is asked to (`-mllvm -enable-ipra`). For a direct call of a function of the image Mint reads which
scratch registers its code and the code of everything it calls write. A value that is read behind the call survives there
when nothing writes its register.

- **Where the callee returns something.** Whoever reads that register behind the call reads the result.
- **A result that waits.** A callee without a result that neither writes nor reads the register lets a value in it wait
  for the return of the caller. Behind a pure check every value does. That is a callee which stores nothing and either
  comes back or ends the program. When the check hands the register on to the code that ends the program, and that code
  needs it, the value was an argument of the check and is no result. Behind any other callee every value in `rax` waits
  on x86-64, except for a constant up to 8, which counts the vector registers for a list of arguments. Elsewhere the
  register can hold an argument of the callee as well, so a value that something else reads too is no result.
- **An argument that waits.** A parameter can stay in its register while other functions run. It is one when the code of
  a function that is called behind them reads it.
- **Exceptions.** The unwinder restores none of these registers. A call keeps nothing that its landing pad reads.

A body that runs on behind its last block goes on in the function that begins there. One that ends with a call or with an
instruction without a model does not, because nothing comes back from those. Mint assumes nothing for a call through the
linkage table, an import, an indirect call, an incomplete callee or one that leads to more than 64 functions.

`function_results` compiles 53 functions for 12 targets at four levels, and 13 functions with a stack check for the
three Windows targets. It compares the header and the `prototypes` line with the source. On AArch64, x86-64 and
Windows x64 the recovered functions also run beside the original ones. `function_results_kept`, `call_arguments_kept` and
`number_registers_kept` compile the same sources in such a way that callers rely on the registers of their callees.

Limits:

- A `void` function shows a value when every way back leaves something in its result register, for example a number it
  stored or used as an address.
- On AArch64, ARM and RISC-V a function that returns its first argument without touching the register looks like `void`
  when it uses no argument. So does `return handler ? handler(v) : v;`, which is the same code as `if (handler) handler(v);`.
- A function that itself uses the number its last call returned can show it as its result, also when it is `void`.
- An x87 register always holds 80 bits. On 32-bit x86 such a result shows `double`, or `float` when the function only
  returns a constant that fits. On x86-64 it can only be a `long double`.
- Helpers of a compiler that take their arguments in x87 registers, such as `_ftol` and `_CIpow`, show no argument.
- Only the two integer registers of a result are joined. A second register that the function also reads itself, or that
  an instruction fills which also moves the stack pointer (Thumb `ldrd r0, r1, [sp], #8`), shows a word, unless a caller
  reads it. What a division helper such as `__aeabi_ldivmod` leaves in `r2` and `r3` is `op_undefined()`.
- A result that is only copied from one whole register into another, and that nothing else reads, shows `double`.
- A body with unknown parts shows a word instead of `void`. So does one whose every way back is a call of a function that
  nobody knows, for example through a pointer.
- An argument that waited while another function ran is missing in a call of an unknown function, whose signature is
  unverified in any case. In a call with a list of arguments it is missing with the remark that there can be more.
- On 32-bit ARM a call leaves the whole of a register from `q0` to `q3` alone or nothing of it. A number that waits
  there beside one that the callee writes is `op_undefined()`.
- Files that GCC compiled were not tried. The rules are tested with clang and its option.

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
  call. Registers that the code of the callee provably leaves alone are the exception, see above.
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

## Jumps inside a function

Sources: `analysis/indirect_flow.cpp`, `guarded_switch.cpp`, `label_tables.cpp`, `address_entries.cpp` and
`decided_branch.cpp`. Suites: `switch_matrix`, `address_entries`, `computed_transfers`, `decided_branches`, `open_tables`,
`open_switches`, `conditional_code`.

- **Proven targets.** The list of targets is a proof when every way to the jump gives an address out of a finite set, or
  when something limits the index of its table: a comparison in front of it, a mask, the remainder in `byte % 7`, or a
  byte that chooses among 256 whole addresses. The compared value may be the lower part of a register whose upper part
  nobody knows, as long as only the table read extends it: `cmp w0, #3; b.hi 9f; ldrb w1, [x1, w0, uxtw]`. The table lies
  in memory that nobody writes, or that the loader makes read-only after it has corrected the words in it. If the
  function has another jump with an unknown target, the list is a possible one, because that jump could lead between the
  comparison and the table. Its cases are shown and marked. On ARM the jump itself can be the test. GCC writes a `switch`
  as `ldrls pc, [pc, r0, lsl #2]` in front of a table, or as `addls pc, pc, r0, lsl #2` in front of a row of branches.
  On 32-bit x86 the address of the table and the index can wait in the frame while the function calls another one, see
  [jump tables on 32-bit x86](memory-effect-model.md#jump-tables-on-32-bit-x86).
- **Tables of labels without a limit.** `goto *labels[*code++]` tests nothing. Mint reads the table that the jump loads
  its target from, up to the first word that is no code address, the next address that the function names in the data, or
  4096 words. Labels of the function become cases with their index and other words are left out; a table that starts with
  such a word, or that names more than 256 labels, is not used. This is no proof: the index can go past the end, and
  another table can follow without a gap. So the text says `possible targets, not a proven list`, any other value stops at
  `__builtin_trap()`, and the function stays incomplete. A label lies between the ends that a symbol or unwind data gives
  the function. Without them it has to lie in front of the next function, and the code has to have made a frame, because
  a function without one can also jump through a table of other functions.
- **Tables of distances without a limit.** When the compiler knows every value of the index, nothing in front of the jump
  tests it, as in the `match` of Rust or with `__builtin_unreachable()` as the default in C. Then the cases go on up to
  the end of the table. This is no proof either, so they are marked in the same way. A table needs at least two labels and
  has at most 256 entries. An entry that leads out of the function ends it. One that leads to the end of the function or
  to its constants stands for a value without a case and is left out.
  - ARM and Thumb code keeps the table right behind its jump: `tbb [pc, r0]`, `tbh`, `add pc, r1, r0`. It ends at the first
    label that it names, at the next address that the function names, or at code that something else leads to. A table of
    bytes or half words has to end exactly where code starts, because small numbers find a label too easily.
  - Everywhere else the table lies in read-only data or behind the function:
    `lea rcx, [rip + table]; movsxd rax, [rcx + rdi*4]; add rax, rcx; jmp rax`. It ends at the next address that anything
    names: an instruction of the program, a word that the loader corrects, a symbol, the end of a section or a segment, or
    a directory of a PE file. A table of bytes or half words has to go on up to that address. Empty bytes that only fill
    the space in front of it are left out.
- **Numbers that are addresses.** In a file that the loader can move, a number in the code is an address only when it is
  counted from the program counter, or on 32-bit x86 from the global offset table, or when it comes from a word that the
  loader corrects. A number such as `0x808` ends no table there. In a file with a fixed place every number can be one.
- **Conditions that never change.** Obfuscated code jumps over bytes that are no code, as in `xor ecx, ecx; je 1f`. A
  jump gets one way when the up to eleven instructions right in front of it set everything that its condition needs. A
  jump that was not taken in front of it counts too, so `jz 1f; jnz 1f` always ends up at the label. The other way is not
  followed. The listing says `always taken` or `never taken`, and the pseudo-C lists such jumps in its first lines. When
  anything else leads between those instructions, the jump keeps both ways. Memory, calls, ranges of values and arithmetic
  such as an even `x * (x + 1)` decide nothing, and neither does an earlier jump with two ways. The decision belongs to
  the instruction: if one function jumps in between, the jump has two ways in every function that contains it.

Not solved: a table without a limit whose address no instruction shows. Microsoft's compiler for x64 counts such a table
from the start of the image, and a 32-bit x86 file can lack the address of its global offset table. The jump stays
unresolved then. A condition that never changes is not looked for inside a Thumb `it` block.

## Instructions under a condition

Sources: `ir/lifter_arm32.cpp`, `ir/lifter.cpp`. Suite: `conditional_code`.

Nearly every ARM instruction can have a condition, and in Thumb code `it` gives one to up to four instructions behind it.
Neighbours with the same condition or with the opposite one are one test in the IR, so that all of them run or none does:
`itt eq; ldreq r11, [sp], #4; popeq {r4, r5, r7, pc}` is one way out of the function with one stack pointer. A run ends
where something else jumps to, behind an instruction that sets the condition, and after 64 instructions. When a run only
writes registers, it stays a choice between two values, as in `r0 = c ? r1 : r2`. A call under a condition ends only the
path that makes it, also when the callee never returns.

## Transfers that leave a function

- **Calls that do not return.** `deriveNoReturn` starts by assuming that no body has a normal exit
  and removes every body that can reach a return, an unknown transfer or the end of its code. Imports
  count only by exact name behind a stub, a thunk or a loader slot (`noReturnImportPrototype`). In a PE file
  `TerminateProcess` counts when it gets the running process: the result of `GetCurrentProcess` or the constant -1.
  Instructions that always stop a program, such as `udf`, `unimp` and `ud2`, end a path too.
  Discovery stops behind a call of such an import or function, since what
  follows can be constants, padding or another function. Which functions these are follows from the bodies, so Mint
  repeats the search until the list stays the same, at most eight times. If it does not, the Log says so, and the code
  behind every call is read. A patch to the callee changes its callers. A library can call its own function through its
  linkage table, and another library can replace that function. Such a call ends the path only when nothing but filler
  stands behind one of the calls: then the compiler knew that nothing comes back. Suite: `no_return`.
- **Breakpoints.** Mint probes the instructions after `int3`, `bkpt`, `brk #0xf000`, `ebreak` and `c.ebreak`
  without adding them to the function. The probe stays within the executable segment, known function and data
  boundaries, 4 KiB from the breakpoint and 512 instructions. Every reachable instruction must have a path to a
  return. An unknown jump, another trap, zero fill or a run of padding at the start of an unbounded body stops the
  probe. On success a separate block holds the continuation. Pseudo-C marks the assumed resume with
  `op_breakpoint()` and reports `partial`. Other `brk` values and deliberate crash pairs still end the path.
- **Tail branches.** `lowerTailExits` rewrites a direct branch to a known entry as call and return on
  AArch64, ARM, Thumb, RISC-V, x86-64 and 32-bit x86. The stack pointer must equal its entry value on every
  path. Where a register holds the return address, it must be the entry value or a word reloaded from this
  frame. The content of that word is trusted to the ABI, as it is for `ret`. A conditional branch gets its own
  block. If both prototypes are declared and the machine state is proved, `kTailCall` keeps its stronger contract.
  In a PE file a direct jump to an import thunk (`jmp [slot]`) ends the function as a jump to a PLT stub does.
- **Where a function without a symbol ends.** A jump at its end can lead to another function, or to an end that several
  functions share. It leaves the function when something calls the target, or an address names it, and the frame is gone
  in front of the jump. Without that proof the code stays in the body, and other functions that lead there have it too. A
  body that runs on into the next function without a jump calls it and returns, but not behind a call and not with its
  frame still there. A jump that leaves only because an address names the target does not make the target a proven
  function. Suite: `leaving_jumps`.
- **Calls and jumps through an import slot.** Code built with `-fno-plt`, `__declspec(dllimport)` or for Mach-O takes
  the address of an import from the word that the loader fills. `bindImports` turns such a transfer into a direct one
  to the slot when every path loads its target from that slot. The import then gives the name, the declaration, the
  library contract and the fact that it does not return. Only slots that nobody but the loader writes count: a pointer
  variable of the program that starts with the address of an import stays an indirect call. A jump ends the function
  only when the frame is gone in front of it. Suite: `import_slots`.
- **Windows x64 Control Flow Guard.** The PE load configuration identifies the dispatch slot by its preferred VA.
  Without that directory Mint also accepts the exported data symbol `__guard_dispatch_icall_fptr`. A call or jump
  through that slot uses the pointer in `rax`. Mint follows full-width copies within one basic block and stops
  at a clobber or another call. The register holding the dispatcher supplies no argument. The Pseudo-C notes that
  the runtime check is implicit. A check-only slot, an unlabelled variable and a register with unproven origin
  retain their ordinary semantics. The tail-call and target proofs still apply. Covered by `guard_dispatch`.
- **Computed jumps to one place.** A linker leads a jump through a few instructions of its own when the target is too far
  away or uses the other instruction set: `__ThumbV7PILongThunk_free` ends with `bx r12`. `Function::leavesFor` names the
  target of such a jump when the proof over all paths finds exactly one and the function does not own it. `bindJumps` then
  makes it a direct jump, and the rules for tail branches apply. A target that is only likely changes nothing.
  Suite: `linker_thunks`.
- **Calls through a pointer at the end.** A compiler makes a jump of the last call of a function:
  `jmp [rax + 0x28]` for `return object->method();`. `recoverIndirectFlow` follows the target back on every way. It has to
  come from where programs keep the address of a function: a register or a stack word that the caller has filled, the
  result of a call, a word behind a pointer, a variable, or a table with an index. Whatever the function has put into a
  word of its own frame counts, and so does what a callee can have put there. `CodeAnalyzer::isPointerExit` asks the rest.
  The stack pointer and the return address have to be as at the entry. Where the file says what a variable or a table
  holds, that has to be the entry of a function, and a table has to name at least one. No label of this function may have
  its address in use, unless a jump is known to go there. `lowerTailExits` then writes an indirect call and a return. The
  target stays unproven, and the call has the remarks of every call through a pointer. A jump with several known targets
  is a call, too, when all of them are entries of functions. Every other jump stays an unresolved transfer. Suites:
  `pointer_exits`, `indirect_flow`, `call_arguments`.
- **Stubs of own functions.** A library that is linked without `-Bsymbolic` calls its own exported functions through its
  linkage table, so another library can replace them. `ElfImage::linkedFunction` names the function that the loader binds
  otherwise. The stub shows a call of it with its arguments, and the text says that it can be replaced. The memory model
  assumes nothing about such a call. Suite: `pointer_exits`.
- **Pieces that a linker moves.** For a fault of the Cortex-A53 a linker moves a load or a store out of its function, for
  one of the Cortex-A8 `lld` leads a Thumb jump through another one. The symbol table has a function for each piece:
  `__CortexA53843419_…`, `__CortexA8657417_…`, with GNU `ld` `e843419@…` and `__erratum_835769_veneer_…`.
  `ElfSymbol::moved` marks these, and they start no function. So the piece belongs to the function that jumps there. Only
  one that is called is a function of its own. Suite: `moved_code`.
- **Callees that remove their arguments.** On 32-bit x86 a function can end with `ret n`. `addCalleeCleanup` moves the
  stack pointer up behind each call to such a function; behind a protected call that is in the next block, because a
  landing pad starts with the frame of the call. The number of bytes comes from the first of these that knows it:
  1. the code of the callee: `deriveRemovedArguments` reads `n` from every return. A jump to another function counts as
     the return of that function, and returns that disagree prove nothing;
  2. a declaration, for example `@stdcall32 uint32_t(uint32_t a, uint32_t b)`;
  3. the name of the import: `_name@8` takes 8 bytes, and the functions of the C runtime take none. `@name@12` counts
     arguments in `ecx` and `edx` too, so it takes between 4 and 12. Most import tables have only the plain name,
     `MessageBoxA`, which says nothing;
  4. the code around the call (`StackBalance`). All ways to a place have one stack pointer there. A function returns
     with the stack pointer that it was entered with, and it finds the registers of its caller where it has put them.
     What lies below the stack pointer is lost, so the pointer stays below the return address and those registers. This
     gives equations for the callees of a function;
  5. on Windows, the code around the calls of the same import in up to eight other functions. When two of them
     disagree, none of them counts.

  Where a choice is left, Mint assumes the likely number: what the caller has pushed for this call, or nothing when the
  caller cleans up. The text says so only where a read from the stack depends on it: `Nothing shows how many bytes this
  callee takes off the stack, so what is read from the stack behind the call can be wrong`. A declaration settles it.
  On Linux a callee takes at most the address of the structure that it returns. When one word is missing and two callees
  could have it, the one that gets an address in the stack frame has it. If both get one, the text has the remark.
  Suites: `callee_cleanup`, `removed_arguments`.
- **Helpers that make room on the stack.** Windows wants each page of a large frame to be touched in order. On 32-bit x86
  the compiler calls a helper for that, `__chkstk` or `_alloca_probe`, which also lowers the stack pointer of its caller
  by the number in `eax`. Most files do not name it, so `stackRoom` runs small functions that set the stack pointer in
  the interpreter, with four sizes. `addStackRoom` then lowers the stack pointer behind the call. The variants that round
  to 8 or 16 bytes are known too. A helper that only touches the pages, as for x64, is an ordinary function. Not covered:
  a jump table whose proof needs a stack slot behind such a call. Suites: `stack_room`, `callee_cleanup`.
- **Results that are passed on.** A function can return the result of its last call without naming the result
  register. If its prototype declares a result, or if it has no prototype, that register is followed all the same.
- **Interior pointers.** A relocation that points strictly inside one `.eh_frame` range is a label, not
  a function, unless a symbol or a direct call also names it. A file without unwind ranges has no such proof. There a
  relocated address that nothing calls is a label when it belongs to a table that an indirect jump inside a function
  loads its target from, or when the code at the address cannot be entered by a call: it uses a register that no
  caller fills, or it returns from a frame it did not make. The jump can get the address of the table on several ways or
  from the frame. A table ends where the code names another address in the data; a step on the way to an address, such
  as the page that `adrp` gives, names nothing. What a label calls is a function, also when that call does not return
  and data follows it. It is a proven one when the code behind the label belongs to a function, see
  [jumps inside a function](#jumps-inside-a-function), and a candidate otherwise.

Tests: `compiler_idioms` (seven targets, a patched `ret n`, undo, reopen), `callee_cleanup`, `memory_trace`,
`import_slots`, `invalidation` (a callee stops returning, undo, reopen), `semantic_differential`.

## Functions that only their address leads to

Source: `analysis/address_entries.cpp`, `analysis/code_analyzer_entries.cpp`. Suites: `address_entries`, `leaving_jumps`,
`elf32`, `analysis_memory`.

A callback, a handler or an entry of a table has no caller in the image. When no symbol, unwind entry or debug record
names it either, its address is the only trace. After the ordinary discovery Mint looks for such addresses in three
places: values that known code computes and stores, passes, returns or compares (origin `address`), words that the
loader corrects (origin `relocation`), and entries of the ARM unwind table that do not unwind (origin `address`, see
below). An address becomes a function when all of this holds:

1. In an image that the loader can move, the value follows the image: it comes from the program counter or from a
   corrected word. A plain number counts only in an image with a fixed address. The address behind a call, which many
   machines keep in a register, does not count.
2. It lies in a code section, in bytes that no better-founded function owns, and not inside an unwind range. The first
   four bytes are not all empty.
3. The code there decodes to its end, does not run into the start or the middle of another function or into the next
   section, and ends with a return, a tail jump, a call that does not return or an endless loop.
4. Nothing in the code contradicts an entry by a call: it uses no register that no caller fills, reads no condition
   that nobody set and returns only from the frame it made. A register that got a value on some of the ways to a place
   does not count there, because a condition that is tested twice can choose the way. Neither does `xor r14d, r14d`, which
   only names the register to clear it.

What such a function calls is followed in the same way, so the search repeats until nothing is added. A function found
like this stays a candidate: `functions` marks it, and its details name the instruction or the word that led to it. A
patch that removes the address removes the function.

Three kinds of files need more than that:

- **ELF.** A corrected word makes a function at once, and that keeps the code of its neighbours apart. When nothing calls
  the function, the rules above decide whether it stays. They look at its code up to the first calls only: what stands
  behind a call that does not return can belong to something else. The code may run on into the code that another word
  names, because that one can be a label. So a word that names constants, a label or the empty place behind the last
  function rarely makes a function.
- **PE.** A function without a frame has no unwind entry. When a word of the data names it and another function ends with
  a jump to it, the other one has its code, too. It is still a function of its own, unless code runs into it, or unless
  the function that has its code jumps through a table that Mint could not read. Then the word can name a label.
- **Mach-O.** To Apple's linker the table of a `switch` between two functions looks like a function, so the list of
  function starts has it. Mint shows no function there when a jump uses the table.

Not found:

- pointer tables in images without relocations, because a word of data proves nothing there;
- a function that only a tail call reaches and whose bytes another function already covers, and one that itself ends
  with a jump to such bytes, unless they are a piece that the linker put there and that jumps on;
- on 32-bit x86 without optimization, addresses that are counted from an image base kept on the stack, when a call
  stands between the two.

### The unwind table of 32-bit ARM

Source: `analysis/unwind_roots.cpp`. Suites: `unwind_starts`, `elf32`.

`.ARM.exidx` lists where functions start, in order, also in a file without symbols. Linkers join neighbours that unwind
alike, so a function can have no entry, and no entry tells where its function ends.

- An entry that says how to unwind starts a function (origin `unwind`), and the function is proven.
- An entry that does not unwind stands at a function, at data or where the code of a file ends. So it only names an
  address, and the rules above decide. The last entry is left out then, because every linker ends the table that way.
- No function goes on behind the next entry, so an address there is no label of its computed `goto`.
- The table does not tell ARM from Thumb. A symbol, a call or a pointer to the function does. For the other functions the
  nearest ones on both sides do, because neighbours come from the same file. Where these differ, the first words of the
  code decide: nearly every ARM instruction has the condition `always` in its four highest bits.
- A pointer to Thumb code has its lowest bit set. This alone decides for the start of the program, for initializers and
  for addresses that code names. A word of the data without that bit names ARM code or a label in Thumb code. When the
  last named function in front of it is Thumb code and the table does not have the address, the first words decide.
- A table that is not sorted, leads out of the file or has an unknown form is not used at all, and a warning says so.

## Storage of declared types

Roadmap: ABI-01. Suites: `abi_matrix`, `analysis_depth`, `aapcs_aggregate_storage`, `riscv_abi`.

`abi_matrix` compiles one function per combination of a tested type (10 scalars, 24 aggregates), 23 mixes
of preceding integer and floating arguments, and returned argument. Mint's ABI model places the arguments,
the interpreter runs the lifted body, and the returned object and the preserved registers are compared.
Undefined bits hold noise. It covers `-O0` and `-O2` of every convention below.

| Convention | Declared types | Without a declaration |
| --- | --- | --- |
| `aapcs64` (little and big endian) | scalars, HFAs, aggregates in registers, on the stack and by reference, `x8` result | `x0`-`x7`, `v0`-`v7`, result in `x0` or `v0` |
| `sysv64` | scalars, INTEGER/SSE eightbytes including arrays, MEMORY class, hidden result | `rdi`...`r9`, `xmm0`-`xmm7`, result in `rax` or `xmm0` |
| `windows64` | scalars, 1/2/4/8-byte aggregates, by-reference aggregates, shadow space | `rcx`, `rdx`, `r8`, `r9`, `xmm0`-`xmm3`, result in `rax` or `xmm0` |
| `cdecl32`, `stdcall32` | scalars and aggregates on the stack, hidden result, `float` and `double` in the top x87 register | stack words the callee loads or takes off the stack, result in `eax` or on the x87 stack |
| `clang-local32`, `gcc-local32` | scalars in `ecx`, `edx` or `eax`, `edx`, `ecx` and in `xmm0`-`xmm2` | the same, for functions of the image, result in `eax` or `xmm0` |
| `aapcs32` | scalars, aligned pairs, aggregates split between registers and stack | `r0`-`r3`, result in `r0` |
| `aapcs32-vfp` | as above, with `f32`, `f64` and aggregates of up to four of them in `s0`-`s15` | `r0`-`r3`, `s0`-`s15`, result in `r0` or `q0`; also for functions of the image in an `aapcs32` file |
| `riscv32`, `riscv64`, `f` and `d` variants | scalars, mixed aggregates, NaN boxing, split pairs | `a0`-`a7`, `fa0`-`fa7`, result in `a0` or `fa0` |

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
