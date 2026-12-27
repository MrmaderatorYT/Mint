# Known issues

The engineering register is [docs/production/known-issues.md](../production/known-issues.md).
This page restates it for users: what each open finding means in the workspace,
how to work around it, and which gaps are not defects but unfinished
qualification.

Status of this page: `restated from the register on 2026-12-28`. Nothing
here was newly reproduced except where it says so.

Open findings on this revision: BLK-31, BLK-42, BLK-100 to BLK-102,
BLK-105 and BLK-106.
BLK-07, BLK-09 to BLK-30, BLK-32 to BLK-41, BLK-43 to BLK-99, BLK-103 and BLK-104
are fixed in 0.10 Preview, and so are the 0.6-era findings BLK-01 to BLK-04 and BLK-06. BLK-05 was a build-procedure defect; the 0.8 artifact no longer shows it, but no pipeline
guard was verified. BLK-08 was not confirmed.

## Open

### BLK-31 — upper half of `rax` after a 32-bit `cmpxchg`

Before, x86-64 Pseudo-C had zero in the upper half of `rax` when the compared values were equal. Now this half
stays, as the manual of the processor says. The check on an x86-64 processor has not run yet, so the entry stays
open. Compiled code does not read this half.

### What else you can run into

| ID | What you see | What you can do |
| --- | --- | --- |
| BLK-42 | Pseudo-C ends at a break point such as `int3`, `bkpt` or `ebreak`, although a debugger can go on behind it. | Continue in the listing. |
| BLK-100 | 32-bit ARM: a call through a pointer, or of a function that Mint does not know, shows two arguments as one, such as `op_abi_unpack_uint64_t(0x3e8, 0x7d0)`, and leaves out the one in front of them. | These can be the third and the fourth argument. The second one is then in `r1`, see the listing in front of the call. |
| BLK-101 | Comparison of two versions of a program for ARM64 or RISC-V: small functions such as `malloc@plt` count as changed, although only their place is another one. | They need no review when both have the same name. |
| BLK-102 | Windows programs for x64 with Control Flow Guard: a call through a pointer does not say which pointer. It shows a variable or a small function of the runtime instead. The arguments are right. | The pointer is in `rax`, see the listing in front of the call. |
| BLK-105 | The automatic checks of this repository on GitHub, which run on Linux, have been red since 0.9 Preview. The app is not affected. | Run the checks on macOS with `app/hosttest/run.sh`. |
| BLK-106 | The test `quality_baseline` fails in another build folder than the one of its samples, although the results are the same. | Ignore its lines `input … differs` when it lists no other difference. |

## Fixed since 0.6, keep in mind on older builds

| ID | Effect on old builds | Now |
| --- | --- | --- |
| BLK-01 | A decompile of a missing address printed `error` but the process exited 0 and batch recorded `ok`. | Exit 1, `status: failed`, `analysis_status: error`. Verified here: see [Unknown and fallback behaviour](unknown-and-fallback.md#a-wrong-address). |
| BLK-02 | The AArch64 sanitized probe's own origin tally overran an array (harness, not product). | Tally covers every origin. |
| BLK-03 | `PlatformJniProbe` failed on permitted loopback because of a stale feature-list expectation. | Fixture validates current negotiation; full JNI suite passes. |
| BLK-04 | Default corpus build could not generate the big-endian fixture with stock NDK `llvm-objcopy`. | Reproducible recipe; four sanitized big-endian suites. |
| BLK-05 | The 0.6 APK/AAB embedded a different revision than the tag. | Build after commit. Checked here: the local `Mint-0.8-Preview-Pixel.apk` embeds `4dcfdf3…`, which is the `0.8-preview` commit. A pipeline rejection rule is still not verified. |
| BLK-06 | PE32+ ARM64 was documented as if Windows64 prototype storage worked for it. | PE32+ AArch64 loads; the Windows ARM64 ABI is explicitly unsupported (see the [matrix page](support-matrix.md#what-is-experimental)). |
| BLK-07 | Large x86-64 programs, and some for AArch64, were analyzed again at every reopening. For the C++ library of the NDK that took 13 s on a Pixel 7a and 19.5 s on a Galaxy Tab S5e. Keep the project open there; a slow reopening is no sign that edits were lost. | The saved analysis is used. The same tablet needs 4.5 s; see the [measurement](../../quality/performance/sm-t720.md). |
| BLK-11 | Pseudo-C left out arguments of a call when the called function had no declaration. | Mint finds them and says how; see [a call without a declaration](unknown-and-fallback.md#a-call-without-a-declaration). |
| BLK-12 | On AArch64 a string could be shown as another string plus a distance. | The string itself is shown. |
| BLK-20 | Pseudo-C said `void` for a function that returns its own argument, for example a constructor or `operator<<`, and on x86-64 for one that passes on the result of its last call. The status could still be `complete`, so do not trust `void` in older builds. | The result is shown; see [a function without a declaration](unknown-and-fallback.md#a-function-without-a-declaration). |
| BLK-21 | Pseudo-C stopped or failed with `does not dominate` where a program jumps into the middle of an instruction. | All paths are followed. |
| BLK-22 | Some Windows programs were refused with `PE section has invalid virtual/file range`. | They open with a warning. |
| BLK-23 | Calls of Windows functions had no name, and neither had calls in ELF files built with `-fno-plt`. | They have the name, the declaration and the library contract of the import. |
| BLK-24 | x86-64: one unusual instruction stopped the Pseudo-C of the whole function. Reads through `fs:` and `gs:` were shown without the base of the segment, so the stack guard looked like a read from address `0x28`. | The address is complete, for example `in_fs_base + 0x28`. |
| BLK-25 | Callbacks and handlers were missing from the list of functions, mostly in 32-bit Windows programs. | They are listed as candidates, and the details name the instruction or the table that leads to them. |
| BLK-10 | 32-bit Windows: behind a call of a WinAPI function, stack variables in Pseudo-C were off by the size of its arguments. | They are right, and the call shows its arguments. Where nothing shows the size, the text [says so](unknown-and-fallback.md#a-function-that-takes-its-arguments-off-the-stack). |
| BLK-13 | 32-bit x86: code with floating-point numbers had no model, and Pseudo-C folded less than for other architectures. | x87 instructions are shown as calculations, see [the x87](unknown-and-fallback.md#another-rounding-of-the-x87). |
| BLK-14 | 32-bit ARM: Pseudo-C went on into the constants behind a call that never returns, and stopped at a `switch` with a table of distances. Calls of such functions could lose arguments. | The path ends at the call, and the cases are there. |
| BLK-15 | 32-bit ARM: a string argument appeared as a number plus a loaded word. | The string is shown. |
| BLK-16 | The header of a function could name other parameters than its calls. On 32-bit x86 it always said `(void)`. | The header names the parameters that the calls show; see [a function without a declaration](unknown-and-fallback.md#a-function-without-a-declaration). |
| BLK-17, BLK-64 | Development builds after 0.9 left out most names that 0.9 had given to local variables. | They are shown, and the Log says which ones were not found; see [names from 0.9](backup-and-recovery.md#names-from-09). |
| BLK-18 | A listing that starts in ARM code of a mostly Thumb library showed wrong instructions. | The listing uses the mode of the function. |
| BLK-19 | 32-bit targets: the upper half of a 64-bit call result was `op_undefined()`. | The call has a 64-bit result. |
| BLK-27 | An interpreter loop or another function with a computed `goto` ended at `__builtin_trap()` after `Unresolved indirect transfer`. The code behind the labels was missing. | The labels are cases of a `switch`. The text says that the [list is not proven](unknown-and-fallback.md#a-jump-through-a-table-of-labels). |
| BLK-28 | 32-bit ARM libraries: a function that ends by calling an import showed a call of `__ThumbV7PILongThunk_…` without arguments, or of an unnamed function. | The call has its arguments, and without symbols the name of the import. |
| BLK-29 | 32-bit ARM libraries without symbols: a function that ends by calling another one showed the parameters and the code of that one too. | It ends with the call. |
| BLK-30 | Obfuscated programs: Pseudo-C ended at `Unresolved indirect transfer` in many functions, also in simple ones, and callbacks were missing from the list of functions. One function with eight or more computed jumps in a row was enough. | Such jumps are followed and read as straight code. If the targets of a function do not settle, only that function stays open, and the Log [names it](unknown-and-fallback.md#a-computed-jump). |
| BLK-32 | Obfuscated programs: `if (0x1)` in Pseudo-C, with `__builtin_trap()` in one of the two ways, and the function stayed incomplete. | Only the way that the program takes is shown, and the first lines [name the jump](unknown-and-fallback.md#a-condition-that-never-changes). |
| BLK-33 | AArch64 programs built with GCC: a `switch` over a parameter ended at `__builtin_trap()` after `Unresolved indirect transfer`. | The cases are there. |
| BLK-34 | 32-bit ARM: Pseudo-C of an import stub such as `free@plt` read the slot of another import. | It is the slot that the name belongs to. |
| BLK-35 | 32-bit ARM: a function that ends under a condition was `partial` with `Branch leaves the recovered function`. | It has an `if` with the call and the return in it. |
| BLK-36 | A function that returns a value on one path and ends in a call that never returns on another, such as `return luaL_error(L)`, was shown as `void`. | It shows its result. |
| BLK-38 | The line `OLLVM findings: …` stood above ordinary functions, as if the program was obfuscated. | The line describes what is there, for example a condition that never changes, and names the place. |
| BLK-39 | Pseudo-C had no model for instructions that always stop a program, such as `brk`, or read on behind them. | They end the path. |
| BLK-40 | 32-bit ARM: the code behind a call under a condition, such as `if (n > 9) abort();`, could be missing after `Missing conditional successor`. | Both ways are there. |
| BLK-41 | Thumb: an instruction could get a condition that belongs to another place in the program. | It has its own. |
| BLK-43 | 32-bit ARM programs built with GCC: a `switch` ended at `Unresolved indirect transfer`. | The cases are there. |
| BLK-50 | A function that runs on into the next one ended at `__builtin_trap()` after `Missing continuation after recovered block`. | It calls the next one and returns. |
| BLK-51 | 32-bit ARM: one conditional instruction in constants that were read as code stopped the Pseudo-C of the whole function. | Only that place is marked. |
| BLK-52 | Functions that call an error handler of their own library, such as `mutex::lock` in `libc++`, ended at `__builtin_trap()` after `Missing continuation after recovered block`. | The path ends at the call. |
| BLK-53 | ELF libraries: a small number could appear as a piece of a function name, for example `"ds_00"`. | It is shown as the number. |
| BLK-54 | 32-bit Windows: a function with a large local array or with `alloca` showed wrong stack variables and parameters. | They are right. |
| BLK-37 | x86: Pseudo-C stopped at some common instructions, for example `leave`, `rep movs` and `shlx`. | They are shown. AVX and a few others still stop it; see [the list](../production/semantic-suite.md#instruction-inventory). |
| BLK-56 | AArch64: Pseudo-C stopped at `umsubl` and three related multiplications. | They are shown as a product and a difference. |
| BLK-57 | A function with a complete text could have the status `budget-exhausted`, only because the target of a call was not found. | The status is `partial` and names the call. |
| BLK-09, BLK-62 | DEX: a method that ends with `return-void` had no IR view. The listing had a row for every two bytes, so longer instructions were shown in pieces and as other instructions, and Pseudo-C was wrong behind them. | The listing has one row for each instruction, with the name of the called method and the text of a string. Pseudo-C reads the same instructions. Handlers of exceptions and arguments of calls are still missing there. |
| BLK-26 | A string of 16-bit characters (`L"..."` on Windows) appeared as an address. | It is shown as `u"..."`. A string of 32-bit characters (`L"..."` on Linux and Android) is still an address. |
| BLK-59 | A string of more than 200 characters ended after 200 of them, and nothing said so. | It shows 1,000 characters, and a comment says how many more there are. |
| BLK-60 | A string with other letters than English ones, for example a message in Ukrainian, appeared as an address. The list of strings left out those with a line end. | They are shown, in Pseudo-C and in the list. |
| BLK-61 | Pseudo-C with a table of strings did not compile when one of them had `*/` in it. | It does. |
| BLK-63 | A file with a broken name in it, for example of a function, could stop a debug build of the app. | The name is shown with `�` in place of the broken bytes. |
| BLK-48, BLK-67 | A call of `printf` or a similar function could leave out an argument, mostly on 32-bit ARM. | The format names the arguments, and the call shows each of them; see [a call without a declaration](unknown-and-fallback.md#a-call-without-a-declaration). |
| BLK-55 | 32-bit x86: an argument on the stack was shown as a read of the stack, `*(uint32_t*)(… + 4)`. | The call shows the value itself. |
| BLK-65 | RISC-V and Mach-O for ARM64: the arguments behind a format were missing or wrong. A `double` parameter could be shown as `float`. | They are right. |
| BLK-66 | Mach-O and some ELF libraries: strings were shown as addresses and missing in the list of strings, and constants were listed as functions. | The strings are there, and constants are data. |
| BLK-68 | A string with a colour for the terminal, such as `"\033[31mError"`, was shown as an address. | It is shown. |
| BLK-69 | The header could leave out a parameter that a function only uses to compute an argument on the stack. | It names the parameter. |
| BLK-58 | A call of an unknown function could miss an argument that the caller only passes on, and nothing said so. | The text says that the call can have more arguments. Look at the argument registers in the listing, or declare the called function. |
| BLK-46 | ARM libraries without symbols: functions that only their address leads to could be missing or be candidates. | The unwind table of the library names most of them. |
| BLK-71 | 32-bit ARM files with both ARM and Thumb code: a function without a name could be read in the other mode and show a few senseless instructions. | It is read in its own mode. |
| BLK-44 | A `switch` without a test in front of its table ended at `Unresolved indirect transfer`, except in ARM and Thumb code. It is typical of the `match` of Rust. | The cases are there and marked as possible targets; see [a jump through a table of labels](unknown-and-fallback.md#a-jump-through-a-table-of-labels). |
| BLK-45 | Files without unwind data: a function that was none could start right behind the last instruction of a section, or in constants. | It is not listed. Constants that read like a complete function still are, as a candidate. |
| BLK-49 | Windows x64 and ARM64: a small function that only a table names could be shown as the end of another function. | It is a function of its own. |
| BLK-72 | macOS programs: the table of a `switch` could be listed as a function, `macho_function_…`. | It is not listed when a `switch` uses it. |
| BLK-73 | x86-64 programs without symbols: a function that only its address leads to could be missing when it clears a register, for example with `xor r14d, r14d`. | It is listed as a candidate. |
| BLK-47, BLK-74, BLK-76 | 32-bit ARM and x86 libraries: a function that only its own file calls could miss `float` and `double` arguments, or arguments that it only hands on. Its result was `uint32_t` or `void` instead of a number. | The header and the calls show them. |
| BLK-75 | x86: a register that the program sets to zero was shown as `x ^ x`. | It is `0`. |
| BLK-77, BLK-78 | RISC-V: a `float` parameter was shown as `double`, and the result of a function that calculates with numbers could be missing. | They are right. |
| BLK-79 | A vector, or a `long double` on Android, could be shown as `double` or be missing. So was a `float` that a function only hands on. | They have their own width. On x86-64 a number is still a `double` when the function only saves it or hands it to an unknown function. |
| BLK-80 | A function with many parameters could end with `...` instead of naming them. Windows on ARM64: `...` was missing. | `...` stands only for a list of arguments, as `printf` has it. |
| BLK-81 | A function without a result, or with a number as its result, could show a constant that it only stores. | This is rarer, but a function that returns nothing can still show a word; see [a function without a declaration](unknown-and-fallback.md#a-function-without-a-declaration). |
| BLK-82 | A call of an unknown function could return a `double` that nobody uses, for example a call of `operator delete`. | It has the type of what the caller reads. |
| BLK-83 | A call could leave out a `float` or `double` argument without saying so, when the called function only passes it on to an unknown one. | The number has a line of its own in front of the call, and the text says that the call can have more arguments. |
| BLK-84 | 32-bit ARM: some functions that return a `double` or a `long long` showed `uint32_t`, and the upper half was missing without a note. | The result has eight bytes. |
| BLK-85 | AArch64 and ARM: a call through a pointer did not show its first argument when one instruction had loaded both. | It is shown. |
| BLK-86 | AArch64 and Thumb files with a symbol table: a function could end with a call of `__CortexA53843419_…` or `__CortexA8657417_…`, pieces that the linker moves because of a fault of the processor. A loop could be missing. | The text goes on through the piece. |
| BLK-87 | A call could show a leftover of the call in front as an argument that the function never reads. The call in front then seemed to return something, although the header of its function says `void`. | The argument is `op_undefined()`, and the call in front is `void`. |
| BLK-88 | x86-64: a parameter that a function only hands on could be missing from its header. The call inside showed `in_rdi`. | It is shown. |
| BLK-89 | Programs that GCC compiled with `-O2`: a value that stays in a register while another function of the same file runs could be `op_undefined()`, and a parameter or a result could be missing. | They are shown. Tested with clang and the same optimization, not yet with a file from GCC. |
| BLK-90 | Projects from 0.9: names of local variables in a function that begins with a loop were not shown. | They are shown. |
| BLK-91 | In development builds after 0.9, a function with a very long computation, hundreds of operations one after another, could end Mint or never be finished. | The computation is split into several statements with variables in between. |
| BLK-92 | Files with tens of thousands of functions, and functions with thousands of calls, conditions or loops, took much longer than their size explains. | The time grows only as fast as the size. |
| BLK-93 | In development builds after 0.9, the Pseudo-C of a function that calls many others appeared later than in 0.9. In Lua on a Galaxy Tab S5e each function took 0.23 s, also again after a comment. | Mint keeps what it found out about the called functions. Each further function takes 0.1 s there, and one that was shown before 0.05 s. The first one after opening still takes 0.24 s, in 0.9 it took 0.05 s. |
| BLK-94 | In development builds after 0.9, the text could name a contradiction as the reason for missing fields when the search for them had only reached its limit. | It says that the search did not finish. |
| BLK-95 | In development builds after 0.9, a Windows program could keep the name of the old import when a patch led a call to another one. | The new name appears at once. |
| BLK-96 | A function that ends with a jump to another one leaves that one its own arguments. When they lie on the stack, its header and its calls left them out without saying so, as `take3()` for `take3(a, 7, a + 5)`. Most of these calls are in 32-bit Windows programs, which call functions of another DLL like this. x86-64 programs had it from the fifth or seventh argument on. | The arguments are shown when the function behind the jump shows how many it gets. Otherwise the text says that there can be more. |
| BLK-97, BLK-98 | The header of a function left a parameter out, or said `(void)`, while its Pseudo-C read a register such as `in_rdi`. The calls missed the argument, too. Two different calls needed the value of the parameter, or only an atomic operation read it, as in the counter of a `std::shared_ptr`. | The header and the calls show it. |
| BLK-99 | Pseudo-C of a function ended at `Unresolved indirect transfer` and `__builtin_trap()` where the program calls a virtual method or a callback as its last step. | It shows [the call](unknown-and-fallback.md#a-call-through-a-pointer-at-the-end) with its arguments and returns its result. |
| BLK-103 | A signed release could not be built from the source, because the list of trusted checksums had no entries for lint. | It has them. |
| BLK-104 | In development builds after 0.9, the check `app/hosttest/run.sh archive` did not compile. | It compiles and passes. |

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

Include: app version, engine identity (the first lines of Log, or of Console in
the Ghidra-style windows), device and Android version, the workspace look, the
exact steps, the input's format/ISA, and the failing address. A
short, disassembly-only excerpt or a JSON export is usually enough; the binary
itself is often private and cannot always be shared round the whole team.

Ship the project backup only when someone needs the state, and remember the
archive carries the original binary.

Security-relevant reports go to the same tracker for now
(`github.com/MrmaderatorYT/Mint`); mark them "security" in the title and avoid
attaching the binary. A separate private channel is not configured in this tree.
