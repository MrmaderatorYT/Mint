# Known issues

The engineering register is [docs/production/known-issues.md](../production/known-issues.md).
This page restates it for users: what each open finding means in the workspace,
how to work around it, and which gaps are not defects but unfinished
qualification.

Status of this page: `restated from the register on 2026-12-24`. Nothing
here was newly reproduced except where it says so.

Open findings on this revision: BLK-07, BLK-09, BLK-10, BLK-13 to BLK-15, BLK-26, BLK-29,
BLK-31, BLK-35 and BLK-37. BLK-11, BLK-12, BLK-16 to BLK-25, BLK-27, BLK-28, BLK-30,
BLK-32 to BLK-34, BLK-36 and BLK-38 are fixed in the development tree, and so are the 0.6-era
findings BLK-01 to BLK-04 and BLK-06. BLK-05 was a build-procedure defect; the 0.8 artifact no longer shows it, but
no pipeline guard was verified. BLK-08 was not confirmed.

## Open

### BLK-07 — slow reopen of large ELF64/x86-64 programs

The cause is fixed: the NDK `libc++_shared.so` for x86-64 now reopens from the
saved analysis instead of running full discovery. The time on a reference device
has not been measured again, so the entry stays open.

*Workaround on 0.9 and older:* keep the project open; or accept the wait on
reopen. A slow reopen is not a sign that edits were lost.

### What else you can run into

| ID | What you see | What you can do |
| --- | --- | --- |
| BLK-09 | DEX: a method that ends with `return-void` has no IR view. | Use the listing, which is right. |
| BLK-10 | 32-bit Windows: behind a call of a WinAPI function, stack variables in Pseudo-C are off by the size of its arguments. | Check stack offsets in the listing after such a call. |
| BLK-13 | 32-bit x86: Pseudo-C folds less and suggests fewer structure layouts than for other architectures. | Nothing is wrong in the output; it is only longer. |
| BLK-14 | ARM and Thumb: some functions stay incomplete, for example behind a call that never returns. Calls of such a function can show fewer arguments than they have. | The incomplete places are marked; continue in the listing. What follows a call that never returns are often constants, not code. |
| BLK-15 | ARM and Thumb: a string argument appears as a number plus a loaded word. | Add the two values and open that address. |
| BLK-26 | A string of 16-bit characters (`L"..."` on Windows) appears as an address. | Go to that address: the text is there, two bytes for each character. |
| BLK-29 | 32-bit ARM libraries without symbols: a function that ends by calling one with a variable number of arguments, such as a wrapper of `printf`, shows up to four parameters, and calls of it pass as many. | Leave out the arguments that the caller does not set, or declare the prototype. |
| BLK-31 | x86-64: after a 32-bit `cmpxchg` that finds equal values Pseudo-C has zero in the upper half of `rax`. The processor keeps that half. | It matters only for hand-written code that reads this half. Check it in the listing. |
| BLK-35 | 32-bit ARM libraries: a function that ends under a condition is `partial` with `Branch leaves the recovered function`. | The call and the return in the text are right. |
| BLK-37 | x86: some common instructions have no model, for example `leave`, `rep movs` and `shlx`. Pseudo-C stops there with `__builtin_trap()` and says `Instruction semantics are unmodeled`. | Continue in the listing. |

## Fixed since 0.6, keep in mind on older builds

| ID | Effect on old builds | Now |
| --- | --- | --- |
| BLK-01 | A decompile of a missing address printed `error` but the process exited 0 and batch recorded `ok`. | Exit 1, `status: failed`, `analysis_status: error`. Verified here: see [Unknown and fallback behaviour](unknown-and-fallback.md#a-wrong-address). |
| BLK-02 | The AArch64 sanitized probe's own origin tally overran an array (harness, not product). | Tally covers every origin. |
| BLK-03 | `PlatformJniProbe` failed on permitted loopback because of a stale feature-list expectation. | Fixture validates current negotiation; full JNI suite passes. |
| BLK-04 | Default corpus build could not generate the big-endian fixture with stock NDK `llvm-objcopy`. | Reproducible recipe; four sanitized big-endian suites. |
| BLK-05 | The 0.6 APK/AAB embedded a different revision than the tag. | Build after commit. Checked here: the local `Mint-0.8-Preview-Pixel.apk` embeds `4dcfdf3…`, which is the `0.8-preview` commit. A pipeline rejection rule is still not verified. |
| BLK-06 | PE32+ ARM64 was documented as if Windows64 prototype storage worked for it. | PE32+ AArch64 loads; the Windows ARM64 ABI is explicitly unsupported (see the [matrix page](support-matrix.md#what-is-experimental)). |
| BLK-11 | Pseudo-C left out arguments of a call when the called function had no declaration. | Mint finds them and says how; see [a call without a declaration](unknown-and-fallback.md#a-call-without-a-declaration). |
| BLK-12 | On AArch64 a string could be shown as another string plus a distance. | The string itself is shown. |
| BLK-20 | Pseudo-C said `void` for a function that returns its own argument, for example a constructor or `operator<<`, and on x86-64 for one that passes on the result of its last call. The status could still be `complete`, so do not trust `void` in older builds. | The result is shown; see [a function without a declaration](unknown-and-fallback.md#a-function-without-a-declaration). |
| BLK-21 | Pseudo-C stopped or failed with `does not dominate` where a program jumps into the middle of an instruction. | All paths are followed. |
| BLK-22 | Some Windows programs were refused with `PE section has invalid virtual/file range`. | They open with a warning. |
| BLK-23 | Calls of Windows functions had no name, and neither had calls in ELF files built with `-fno-plt`. | They have the name, the declaration and the library contract of the import. |
| BLK-24 | x86-64: one unusual instruction stopped the Pseudo-C of the whole function. Reads through `fs:` and `gs:` were shown without the base of the segment, so the stack guard looked like a read from address `0x28`. | The address is complete, for example `in_fs_base + 0x28`. |
| BLK-25 | Callbacks and handlers were missing from the list of functions, mostly in 32-bit Windows programs. | They are listed as candidates, and the details name the instruction or the table that leads to them. |
| BLK-16 | The header of a function could name other parameters than its calls. On 32-bit x86 it always said `(void)`. | The header names the parameters that the calls show; see [a function without a declaration](unknown-and-fallback.md#a-function-without-a-declaration). |
| BLK-17 | Development builds after 0.9 left out most names that 0.9 had given to local variables. | They are shown, and the Log says which ones were not found; see [names from 0.9](backup-and-recovery.md#names-from-09). |
| BLK-18 | A listing that starts in ARM code of a mostly Thumb library showed wrong instructions. | The listing uses the mode of the function. |
| BLK-19 | 32-bit targets: the upper half of a 64-bit call result was `op_undefined()`. | The call has a 64-bit result. |
| BLK-27 | An interpreter loop or another function with a computed `goto` ended at `__builtin_trap()` after `Unresolved indirect transfer`. The code behind the labels was missing. | The labels are cases of a `switch`. The text says that the [list is not proven](unknown-and-fallback.md#a-jump-through-a-table-of-labels). |
| BLK-28 | 32-bit ARM libraries: a function that ends by calling an import showed a call of `__ThumbV7PILongThunk_…` without arguments, or of an unnamed function. | The call has its arguments, and without symbols the name of the import. |
| BLK-30 | Obfuscated programs: Pseudo-C ended at `Unresolved indirect transfer` in many functions, also in simple ones, and callbacks were missing from the list of functions. One function with eight or more computed jumps in a row was enough. | Such jumps are followed and read as straight code. If the targets of a function do not settle, only that function stays open, and the Log [names it](unknown-and-fallback.md#a-computed-jump). |
| BLK-32 | Obfuscated programs: `if (0x1)` in Pseudo-C, with `__builtin_trap()` in one of the two ways, and the function stayed incomplete. | Only the way that the program takes is shown, and the first lines [name the jump](unknown-and-fallback.md#a-condition-that-never-changes). |
| BLK-33 | AArch64 programs built with GCC: a `switch` over a parameter ended at `__builtin_trap()` after `Unresolved indirect transfer`. | The cases are there. |
| BLK-34 | 32-bit ARM: Pseudo-C of an import stub such as `free@plt` read the slot of another import. | It is the slot that the name belongs to. |
| BLK-36 | A function that returns a value on one path and ends in a call that never returns on another, such as `return luaL_error(L)`, was shown as `void`. | It shows its result. |
| BLK-38 | The line `OLLVM findings: …` stood above ordinary functions, as if the program was obfuscated. | The line describes what is there, for example a condition that never changes, and names the place. |

## Gaps, not defects

These leave 1.0 gates open and will show up as "works, but unproven":

- **Cancellation outcomes** are not uniform across every entry point. A cancelled
  decompile is distinct; cancellation inside export and automation still lacks a
  verified result/reason with no partial commit.
- **Migration** is verified only for a single local 0.3 → 0.6 in-place update.
  Older Programs, each supported upgrade channel, and archive restore on every
  channel are unqualified. Back up before upgrading.
- **Device acceptance** has no current run: no attached device on the baseline.
  Prior Pixel evidence is narrow; there is no x86-64 Android smoke. Treat the
  device UI as preview.
- **Fuzzing** is a bounded ELF mutation smoke, not the required named parser and
  stateful campaigns.

## Platform limits that are not issues

Read these as design boundaries, not bugs to file:

- DEX/APK is a legacy, read-mostly path: no interpreter, typed ABI, assembler,
  patch export or debugger.
- Mach-O has no dSYM binding; external debug readers take ELF or PE-bound PDB.
- RISC-V E/Q storage and the Windows ARM64 ABI are unsupported
  operations, not partially working ones.
- The interpreter exists only in the host harness; there is no workspace or
  headless interpreter command.
- Trusted plugins are unrestricted native code and can crash the app.

## Reporting a problem

Include: app version, engine identity (the Log's first lines), device and Android
version, the exact steps, the input's format/ISA, and the failing address. A
short, disassembly-only excerpt or a JSON export is usually enough; the binary
itself is often private and cannot always be shared round the whole team.

Ship the project backup only when someone needs the state, and remember the
archive carries the original binary.

Security-relevant reports go to the same tracker for now
(`github.com/MrmaderatorYT/Mint`); mark them "security" in the title and avoid
attaching the binary. A separate private channel is not configured in this tree.
