# Unknown and fallback behaviour

Mint is allowed to fail to prove something. It is not allowed to hide that it
failed. This page shows what an unproven or unsupported result looks like so you
can tell it apart from a good one.

Status of this page: `verified here` on commit `4dcfdf3`. Every block below is
real output from the host build against `app/src/main/assets/libmintdemo.so`
except where marked otherwise.

## The outcome model

Decompilation reports one of `complete`, `partial`, `unsupported`,
`budget-exhausted`, `cancelled`, `error`. The status is a header line in the
output, not a colour or an icon that disappears when you scroll:

```text
/* Decompilation status: partial */
/* partial: Instruction semantics are unmodeled: fcsel (0x4874) */
```

The same status travels to the JSON export, the batch report
(`analysis_status`) and the Android pane. `partial` and `complete` are the two
statuses that produce usable output; the rest still print their diagnostics.

## An unmodelled instruction

```c
    /* unmodelled instruction #357 (sqadd); register, memory and control effects may be unknown */
    v38 = op_undefined();
```

Three things happen at once: the instruction stays in the output, the affected
values become `op_undefined()`, and the result is downgraded to `partial`. Any
value derived from it is treated as unknown, so later folding is conservative
instead of wrong. An unmodelled instruction never disappears.

## Incomplete control flow

Partial flow is visible in three places:

```text
/* partial: Branch leaves the recovered function (0x47ac) */
    (void)(0x48f0); /* transfer target */
    __builtin_trap(); /* stop at the edge of the recovered code */
```

the `5 incomplete` field of `summary` (of 18 edges), and the empty successor
cells in `cfg` output. A branch Mint could not resolve is printed with its
computed target and no fake continuation.

A branch to another function is shown as a call and a return when the stack is back
at its entry value on every path. Otherwise it stays `Branch leaves the recovered
function`. After a call that cannot return, the listing ends with
`__builtin_unreachable(); /* the callee does not return */`.

### After a breakpoint

At `int3`, `bkpt`, `brk #0xf000`, `ebreak` or `c.ebreak`, Mint can show the code a debugger resumes.
The status is `partial` because this assumes the debugger leaves registers and memory unchanged.

```c
    op_breakpoint(); /* continues if the debugger resumes execution */
    return 0x7;
```

If Mint cannot follow the code to a return within the function, it keeps the trap. Check the listing
for other possible paths. The [flow rules](../production/abi-binding-contract.md#transfers-that-leave-a-function)
describe the limits.

### A call through a pointer at the end

Compilers make a jump of the last call of a function, also of `return object->method(value);`. Pseudo-C shows the call
and returns what it gives:

```c
    vf_rax = ((uint64_t(*)(uintptr_t, uint64_t, uint64_t, uint64_t))call)(v3_2, a_rdi, (uint32_t)a_rsi + 0x3, 0x898);
    return vf_rax;
```

The first word behind `call` is the pointer, and the arguments follow. Mint does not know which function this is, so the
report says `Indirect call target unproven`. Mint reads a jump in this way only when the pointer comes from a parameter, a
variable, an object, a table or another call, and when nothing says that it leads into the function itself. Otherwise the
text stops there with `Unresolved indirect transfer`.

On Windows x64, Control Flow Guard can check a callback before calling it. When Mint recognises the dispatch slot,
the pointer after `call` is the callback in `rax`. A comment says that the check is implicit. The listing still shows
the instructions that read the runtime slot.

### A computed jump

Obfuscated code often computes the address where it goes on, as in `adr x16, 1f; br x16`. When every way
to such a jump gives the same place, Pseudo-C goes straight on there. Several known places become a
`switch`. When some way to the jump is unknown, the `switch` has the places that Mint knows and stops at
`__builtin_trap()` for all others, and the function stays incomplete.

A function in which each step depends on many earlier ones can need more work than one analysis may spend.
It then stays open alone, and the Log names it. This line comes from a small test program:

```text
the targets of 1 computed jump(s) or call(s) did not settle and stay unresolved in walk
```

Such an analysis is not reused, so the project takes longer to open.

### A jump through a table of labels

An interpreter often ends each step with `goto *labels[*code++]`. The next number comes from the interpreted program, and
nothing tests it. Mint reads the table until something shows that it is over, and every label in it becomes a case:

```text
/* partial: Indirect branch target unproven: nothing limits the index of the table; its 85 labels in this function are possible targets, not a proven list (0x469a0) */
```

The same happens with a `switch` whose compiler knew that no other value can come, as in the `match` of Rust or behind
`__builtin_unreachable()`. Then nothing tests the number either, and the table goes on up to the next thing that the
program names. When no instruction shows where the table starts, as in x64 code by Microsoft's compiler, the text stops at
`Unresolved indirect transfer`.

All cases that Mint shows are in the table, but the program could have more, or never use some of them. A number without
a case ends at `__builtin_trap()`, and the function stays `partial`. A `switch` with such a remark says
`table indices, not a proven list`. One with `proven table indices` has all its cases.

### A condition that never changes

Obfuscated code can jump on a condition that always gives the same answer, for example right after it has set a register
to zero. The bytes that such a jump skips are often no code at all. Mint follows the way that the program takes and says so:

```text
/* Jumps whose condition never changes: 0x4379 never. The code right before them decides that, and their other way is not followed. */
```

The listing shows `never taken` or `always taken` next to the jump. If you want to see the other way, go to its address there.
Only the few instructions in front of the jump count. A condition that needs arithmetic, such as an even `x * (x + 1)`,
keeps both ways.

### Another rounding of the x87

Old 32-bit programs calculate with the x87, which has registers of 80 bits. Pseudo-C shows such calculations with helpers
like `op_fadd80`, and [`mint_pseudo_c.h`](mint_pseudo_c.h) defines them. A program can choose how the results are rounded.
Mint knows the usual conversion to an integer, which changes the rounding for one instruction. Everywhere else it says:

```text
/* partial: The function sets another rounding of the x87 here, and calculations are shown with the usual one (0x39b1) */
```

The last digits of the results can then differ from those of the program.

## A call without a declaration

A machine call does not say which arguments it has. When you have not declared the called function, Mint finds
them itself and says how:

```text
/* partial: Call signature is inferred from the code of the callee (0x31528) */
/* Inferred call signatures: 9 from the code of the callee, 1 from library contracts, 0 from what is written for the call. … */
    v18_x0 = ((uint64_t(*)(uint64_t, uint64_t))lua_isinteger)(a_x0, 0x1);
```

The types in the cast are only the storage of the arguments: a word, a `float`, a `double` or a whole vector
register. Code for x86-64 saves a `float` like a `double`, so one that only goes on to an unknown function shows as
`double`. Integer and floating-point arguments may be in another order in the source. `A call can have more arguments
than are shown` means that something else can be an argument too, but nothing proves it. Declare the called function to
replace all of this with your own prototype.

This is common when Mint does not know the called function. Then it shows only what the code writes for this one call.
A value that is needed twice, or a parameter that stays in its register, is not shown. An example is
`std::thread::detach()` in the C++ library of the NDK for AArch64. It compares the thread with zero and passes the same
register on, so the call looks like `pthread_detach()` without an argument, and the text says that there can be more.

On 32-bit ARM, `op_abi_unpack_uint64_t(0x3e8, 0x7d0)` can mean one 64-bit argument or two separate arguments,
1000 and 2000. A comment next to the call tells you when both readings fit. In the second case look at `r1` for
the preceding argument. If you know the declaration, enter it to see the correct list.

A string such as `"%s: %d\n"` in a call of `printf` or a similar function says which arguments follow. The call shows
each of them, and a string among them as a string. Formats with numbered arguments, such as `%1$d`, and with a
`long double` are not read; then the text says that the call can have more arguments.

### A function that takes its arguments off the stack

Functions of Windows remove their own arguments from the stack in 32-bit x86 programs. The caller then goes on with
another stack pointer, and only the called function knows by how much. Mint finds the number in the code of the function,
in a declaration, in a decorated name such as `_name@8` or in the code around the call. Once it is known, the call shows
its arguments:

```text
/* partial: Call signature is inferred from the bytes that the callee takes off the stack (0x100013e6) */
```

The arguments on the stack are complete then. A function can have more of them in `ecx` and `edx`; declare it in that
case. When the code allows more than one number, Mint takes the likely one. The text says so when something behind the
call depends on it:

```text
/* partial: Nothing shows how many bytes this callee takes off the stack, so what is read from the stack behind the call can be wrong (0x10001428) */
```

Declare the called function there, for example as `@stdcall32 uint32_t(uint32_t a, uint32_t b)`.

## A function without a declaration

Machine code does not say whether a function returns something. Mint looks at what the function leaves in its
result register before each return. A copied or computed value, or the result of the last call, is shown as the
result. `void` means that the code leaves nothing there for the caller on at least one way back.

A result that takes two registers, such as `uint64_t` on a 32-bit processor, is shown as one value when the function
writes both for its caller or a caller reads both. `prototypes` then lists a second result register.

When the code allows both, the result is shown, because a missing one would be worse. So the header of a function
without a result can still name a word: the register can hold an address or a number that the function only needed
itself. A function that returns its first argument without touching it can look like `void` on ARM, AArch64 and
RISC-V. `prototypes` gives the same answer as the header. Declare the prototype to replace it.

The header names the parameters that the calls of the function show, with the same types. `This function can have more
parameters than are shown.` stands above it when something else can be one too. The small functions that only jump to
another library have this line when Mint does not know what they lead to. A parameter that the function never
uses is missing in its header, although a call can show it. `...` at the end stands for a list of arguments, as `printf`
has one. The name that you give to a register or a stack word at the
entry of the function appears in the header.

A callback, a handler or an entry of a table has no caller in the file. Mint lists it as a candidate when some code
stores or passes its address, when the loader corrects a word that holds it, or when an entry of the ARM unwind table
starts there without saying how to unwind. The details of such a function begin with `Origin: address` or `Origin:
relocation` and name that place. Nothing proves that it is a function, so look at its first instructions before you
rely on it.

## Budget exhaustion and cancellation

Long or pathological functions stop at explicit bounds (nested IR/SSA work,
indirect-flow values and rounds, discovery instructions). The result says
`budget-exhausted`; the partial listing and IR below the bound stay available.
Cancellation is distinct: `cancelled`, and the headless exit status is 130
instead of 1, so automation can tell "user stopped it" from "it failed".

## A wrong address

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so decompile 0xffffffffffffffff
/* Decompilation status: error */
/* error: Decompilation: not-found: no analyzed function at this address */
mint_headless: decompilation: error
$ echo $?
1
```

The error is printed **and** the process exits non-zero. (This was a defect
before: the text said `error` while the process exited 0, so batch jobs counted
it as success.)

## An unavailable operation

```console
$ ./build/hosttest/mint_headless app/build/intermediates/apk/androidTest/debug/app-debug-androidTest.apk json
{"schema":1,"error":"DEX export is not supported yet"}
mint_headless: JSON export is unsupported for DEX/APK
$ echo $?
1
```

DEX/APK is a legacy path: it loads and lists, but there is no interpreter,
assembler, patch export or native ABI storage. You get a stated refusal, not an
empty success.

## An input Mint cannot interpret

Unknown raw architecture, missing mapping and wrong byte order are rejected
before analysis:

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so --raw mips 0x0 0x0 listing 0x0
mint_headless: unknown raw architecture (see mint.architectures() in Lua; load its explicitly trusted decoder first)
```

Likewise `--raw-endian big` without `--raw` fails, and a bad patch target is
named:

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so edit 0x8b00 patch 1f 20 03 d5
mint_headless: bad-format: patch must be uniquely mapped and file-backed
```

`0x8b00` is inside the writable segment but in the zero-fill tail
(`file-backed 448 / 1760`), so it cannot carry a patch.

## Related visible fallbacks

| Situation | What you see |
| --- | --- |
| Unsupported prototype storage (for example RISC-V E/Q flags or a Windows ARM64 PE) | The ABI operation fails with the unsupported convention named; listing and scalar analysis still work. |
| Conflicting inferred layout | The layout is dropped, the decompiler keeps comments and `uintptr_t`, and no field expressions are invented. |
| Stale or invalid analysis snapshot | Reopen falls back to full discovery with a `restored`/`fallback` diagnostic in the Log instead of trusting the cache. |
| Indirect target not proven | The call or branch stays unknown and the owning CFG is incomplete. |
| Call through the import table | The call has the name of the import. The report lists these imports under `Imports the loader binds`, because the loader decides what the call reaches. |
| Skip or unsupported record in DWARF/PDB | The record defers; the report states what was skipped and identity mismatches are fatal. |

## What to do with a fallback

The Pseudo-C details dialog identifies the stage and suggests the next step for each reason. When the address belongs to a decoded instruction, the dialog links to its listing row. Headless reports keep the same address and include `analysis` and `action` in the diagnostic header.

| Reason | Headless action | Next step |
| --- | --- | --- |
| Instruction cannot be modeled | `inspect-listing` | Run `listing ADDRESS` and compare with `ir ADDRESS`. |
| Branch or call target is unresolved | `inspect-cfg` | Run `cfg ADDRESS` and inspect the transfer and its successors at the reported site. |
| A register the call may overwrite is read afterwards | `review-prototype` | Check whether the callee returns a value there, and declare its prototype. |
| ABI argument or return value cannot be bound | `review-prototype` | Review the callee prototype and target ABI storage before relying on its shown values. |
| Call signature is inferred, unverified or comes from a library contract | `review-prototype` | Declare the prototype of the called function when you know it. |
| A call can have more arguments than are shown | `review-prototype` | Look at the registers and stack words written before the call in Listing. |
| Nothing shows how many bytes a callee takes off the stack | `review-prototype` | Declare the called function with its arguments and `@stdcall32` or `@cdecl32`. |
| Inferred layouts conflict | `review-type` | Compare the observations at the reported call and apply a verified layout in the Data Type Manager. |
| Analysis reached its budget | `use-listing-or-ir` | Continue at the reported function in Listing or IR. |

1. Read the address in the diagnostic and look at the listing there. A real
   prologue, call or ordinary arithmetic instruction that falls back is a
   coverage defect worth reporting; a rare/system instruction is expected.
2. Do not trust a value printed from `op_undefined()` descendants. Supply the
   missing fact yourself: authoritative prototype, explicit data definition or a
   type. Explicit declarations win over heuristics.
3. Re-run **Reanalyze** after a patch or a type change. It always performs full
   discovery, so nothing stale survives it.
4. If a supported file falls back in normal code, record the format/ISA pair and
   the address; [Known issues](known-issues.md) says where that goes.
