# MintIR interpreter

The [support matrix](support-matrix.json) classifies `native_ir_execution` as experimental.
The native host harness interprets lifted MintIR in memory. It never starts the image, invokes a
native callee, performs a system call on its behalf or supplies a process, loader or thread model.

## Running a function

Use `Emulator::run` or `executeIr` on a verified `IrFunction`. Seed architectural inputs in
`InterpState`. Use a fresh state for an independent run. A new activation forgets old IR temporaries
but retains architectural inputs and memory. Only a harness that divides one activation into
fragments should set `preserveTemporaries`. After editing or reopening an image, reset the state,
map the current image and lift the function again. No interpreter result is persisted in the project.

A non-OK `Status` reports invalid API use or a function without blocks. An OK status includes normal
and incomplete stops. Inspect `InterpResult::stopReason`, `stopAddress`, `steps` and the flags.
Several IR operations can share a machine address. A return can carry unknown data.
`skippedIntrinsics` and `resumedBreakpoints` expose any assumptions made along a path.

| Stop | Meaning |
| --- | --- |
| `return` | The IR reached a return. Only this sets `returned`. |
| `step limit` | The next operation did not run. Every attempted IR operation costs one step. Empty blocks cost one step to bound empty cycles. The default is 100,000. |
| `call limit`, `temporary limit` | Stop before appending a call or allocating a destination past the configured limit. Defaults are 4,096 calls and 1,048,576 temporary slots. |
| `call` | With `stopOnCall`, record the target and explicit call inputs before any clobber. Without it, record the same event, invalidate caller-saved registers and discard known memory. |
| `tail transfer` | Stop on a terminal transfer regardless of call policy. Record its inputs and target without pushing or popping a return slot. |
| `unmodeled intrinsic`, `unsupported operation` | Default stop before an unknown instruction. Explicit `executeIntrinsics` permits continuation past an intrinsic after invalidating architectural registers and memory. It cannot authorize another unsupported opcode. |
| `trap`, `breakpoint` | A trap always stops. Only `resumeBreakpoints` assumes continuation after a breakpoint without debugger edits. |
| `unknown branch condition` | Neither successor ran. The result sets `hitUnknownBranch`. |
| `unresolved branch`, `indirect branch`, `unresolved conditional branch` | The required branch destination could not be resolved. |
| `block exit`, `ambiguous block exit` | No explicit transfer and either no ordinary successor or several candidates. |
| `unresolved entry`, `invalid block`, `invalid successor`, `invalid call inputs`, `architecture mismatch` | The control flow, operand metadata or mapped state does not fit this run. |

## Memory

`InterpMemory::map` snapshots file-backed bytes and segment permissions, replacing the previous
mapping. Bytes without backing remain unknown until written. A mapped run requires execute
permission at each IR operation's original instruction address. MintIR does not contain a full
instruction fetch width. A data access checks every byte before changing any register or memory,
including both read and write permissions for an atomic read-modify-write. Atomics are indivisible
in a single thread. Clearing unknown effects forgets values but retains the permissions.

`read denied`, `write denied`, `execute denied` and `unmapped memory` identify the first rejected
byte in `faultAddress`. An invalid width or a wrapping range stops with `invalid memory width` or
`memory address overflow` and the starting address. A mapped operation with an indeterminate
pointer stops with `unknown memory address`.

A fresh interpreter with no image uses sparse scratch memory for synthetic IR. Unknown loads there
produce unknown data and unknown-address stores erase memory evidence. Compiler fixtures that
provide a synthetic stack or buffers outside an imported image explicitly opt into
`InterpMemory::Outside::Scratch`. Those extra addresses support data operations only. They cannot
override mapped permissions. This mode supplies no evidence about a real process address space.

See [DYN-05 validation](../../quality/roadmap/evidence/DYN-05/report.md) for the regression tests.
