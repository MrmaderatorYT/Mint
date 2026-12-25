# Memory model of the calling convention (MEM-03, MEM-04)

Status: implemented in `app/src/main/cpp/mint/ir/memory_effects.{h,cpp}`, `ir/memory_contract.h` and
`analysis/library_contracts.{h,cpp}`. `MemoryAnalysisOptions::convention` switches it on. The strict analysis it
stands next to is described in [memory-summary-contract.md](memory-summary-contract.md).

## Two analyses, two questions

| | Strict analysis | Convention model |
| --- | --- | --- |
| Question | What does the code prove? | What holds if the code follows its calling convention? |
| Callee without a body | changes everything | changes what it can reach |
| Write through an unknown pointer | can hit everything | can hit published objects |
| Used by | tail call contracts, guarded switches, recovered prototypes and types | the `General memory` line, hints for recovered types, [jump tables whose address waits in the frame](#jump-tables-on-32-bit-x86) |

Nothing the strict analysis proves is lost in the model; the model only adds. A fact that needs one of the
assumptions below has `assumed` set, and the `General memory` line counts those facts apart. No statement of the
pseudo-C is changed on their account, except for the jump tables named above.

## Where a pointer can come from

Every value carries the set of objects it may point into:

- memory that existed before the function was entered: globals and what callers own;
- one entry per argument position, and one for the rest of the incoming stack;
- the frame of the function, the object of each allocation, and the error number: these are private;
- anything read from memory or returned by a call.

A private object stays private until its address is stored where others find it, handed to a callee that can keep
it, or reached from an object that got out. From then on every unknown write can hit it. Before that no other
code has an address for it.

The slots where a function puts registers of its caller aside belong to no object of the program. An address of a
local variable that got out does not reach them, so the reload before the return still reads the saved register.
This is given up for

- a slot that is written with something else, read in part, accessed atomically or whose address is used for
  anything but its own store and load;
- a copy of the registers that somebody else is shown, as interception stubs make: it starts at a given address
  with argument registers or with a saved register and runs up to the first gap of more than two words;
- a write of known length that starts at a given address and is long enough;
- a function that returns or jumps away with a stack pointer that moved by an unknown amount. An unwinder installs
  the registers of another frame that way, through its own slots.

A function that takes its registers back and jumps into another one, which puts them aside again, still holds the
registers of its caller.

Position-independent code for 32-bit x86 needs the address of its tables in a register: `call next; pop ebx; add ebx,
distance`, or the helper `__x86.get_pc_thunk` of GCC and the same sum. The slot where such a function puts this address
is no object of the program either, on the same terms.

An address is known once everything it is computed from is known, around loops as well. Until then nothing follows
from it. A value that still changes after eight rounds has no known address.

Each part has a switch in `MemoryAnalysisOptions`: `frame`, `saves`, `allocations` and `captures`. The tests use
them to show which fact depends on which part.

## Jump tables on 32-bit x86

This machine has few registers. Without optimization the address of the tables and the index lie in the frame, also
while the function calls another one. On other machines they wait in a register that the callee keeps. The strict
analysis knows nothing about the frame behind a call, so such a table had no proof. Now a guarded switch asks the model
when the strict analysis gives no answer and the missing value comes from the frame. The proof then relies on the
convention in the same way as it does for a register that a callee keeps. Nobody has looked for the callees at that
point, so each of them is taken to get addresses in `ecx`, `edx` and `eax` as well as on the stack.

## What a call can change

1. **A body** gives a summary in terms of its arguments: written ranges, arguments whose pointer it can keep,
   pointers it leaves in memory, and the result (an argument with a displacement, a new object with its size, or
   the set of possible origins). Up to 64 bodies, 16 calls deep; recursion is solved as a fixed point. A session
   keeps the bodies it built, up to 64000 instructions, and drops all of them with every edit, undo, change of
   the project and new analysis.
2. **A library contract** says the same for one function of one library.
3. **Neither**: everything reachable from the arguments and from published objects (`kReachable`).

An argument that a function hands on without a look at it, by a call or by a jump, is an argument of the function
behind it. On 32-bit x86 a jump leaves the arguments on the stack where they are.

A callee that works through a register no convention hands over (Swift passes `self` in `x20`) is followed with
that register. If its caller filled the register, only that caller falls back to the strict analysis.

Direct tail calls count as calls: see
[Transfers that leave a function](abi-binding-contract.md#transfers-that-leave-a-function).

## Library contracts

A contract belongs to a named function of a named library at a stated symbol version. A matching name is not
enough:

- ELF: the version requirement names the library and the version (`memcpy@GLIBC_2.14` from `libc.so.6`). An import
  without a version qualifies only for the C++ runtime and the Android log, and only if every library the loader
  searches first is known not to export the name.
- PE: the import directory names the DLL. Mach-O: the bind entry names the library by ordinal.
- A slot the program defines itself, a slot two relocations disagree about and an edited slot have no contract.

The tables cover bionic, glibc up to 2.42, Darwin's libSystem, the Windows C runtime and three C++ runtimes. An
entry that changes its meaning raises `kRevision`. The pseudo-C names the contracts it used.

One statement goes the other way. A name such as `setjmp` or `vfork` can return twice whoever provides it, so
nothing is assumed behind such a call.

## When the model does not apply

The function gets the strict result when

- the architecture has no described convention, or the control flow has no model of the registers;
- a callee is seen to change a preserved register, to leave the stack pointer elsewhere than the caller goes on
  with, or to read a register that carries no argument;
- the function itself reads a scratch register behind a call and does something with it. Registers wider than a
  pointer are not looked at;
- on 32-bit x86, it reads its stack behind a call and nothing shows how many bytes the callee took off it, see
  [callees that remove their arguments](abi-binding-contract.md#transfers-that-leave-a-function);
- a call can return twice;
- a bound is reached.

## Assumptions

- Code without a body keeps the preserved registers and the stack pointer and takes its inputs from argument
  positions.
- It has no address for a frame, a new allocation or the error number unless one was given out.
- Pointer arithmetic stays in the object it started from. Pointers are not rebuilt from products, quotients,
  comparisons or floating-point values. Code bytes hold no data pointers.
- No pointer reaches a slot with a register of the caller unless one of the exceptions above applies. Code that
  overruns a local variable breaks this, as it breaks the function itself.
- A stack slot above the stack pointer that is read back after a call was not handed over by it.
- A callee without a body on 32-bit x86 gets its arguments on the stack. On Windows it can also get them in `ecx` and
  `edx`. An address that went through an x87 register, as compilers copy eight bytes at once, is still that address.
- The rounding mode of RISC-V belongs to the whole thread. Reading it behind a call says nothing about the callee.
- A function in between that calls something irregular answers for its own registers. The caller further up sees
  an ordinary unknown callee. This includes a callee whose own callee returned twice, and the unwinder.
- `errno` is 4 bytes at the address the library function returns. A replaced `operator new` handler does not
  write through pointers of the caller. The dynamic linker binds an import to the library it names.

## Limits

- Apart from the saved registers the whole frame is one object. If the address of one local gets out, every local
  can change. The bounds of locals are not in the code: a rule that spares what lies below the lowest given address
  finds next to nothing in the corpus and is wrong for a callee that writes downwards.
- What an object holds is one set for the whole function, not one per place. A cleanup call in an exception handler
  can publish an allocation for the ordinary path as well.
- A PE import by ordinal without a name cannot be recognized as a function that returns twice.
- Functions with argument registers of their own (LLVM `fastcc`) get the strict result when a caller fills a register
  that is read back afterwards.
- In Lua for 32-bit x86 the model applies to 890 of 895 functions, with and without symbols, measured on 2026-12-25.
  Before BLK-10 and BLK-13 it was 794. Four of the others call a function that uses registers of its own, and one calls
  `setjmp`.
- Values are not propagated through the facts, and there is no general points-to solver.
