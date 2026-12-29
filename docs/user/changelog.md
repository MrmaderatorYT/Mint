# Changelog

Mint is a preview. Every entry below is a preview release; the number says
nothing about production readiness. 1.0 is gated separately by
[the roadmap](../../now-to-production-roadmap.md) §16 and is not scheduled by a
version number.

Status of this page: `reconstructed`. No user-facing changelog was kept while
these versions shipped, so entries derive from the release commit, the
repository README as it stood, `update_0_4.md`, the
[0.6 baseline report](../../quality/releases/0.6-preview/report.md) and the
[known-issues register](../production/known-issues.md). Dates are tag dates.

## 0.11 Preview — 2026-12-29

Tag `0.11-preview`, `versionCode` 11. 93 of 119 roadmap tasks are closed. Open findings are
in [Known issues](known-issues.md).

- Learn now has 25 offline lessons in five chapters. You can search for an
  instruction, reopen a step from the workspace and continue to the next
  unfinished lesson. Graphs now show when a block jumps back to itself.
- [Settings](settings.md) adds light, dark and OLED themes, accent colors,
  interface and code fonts, workspace power profiles and a battery rule simulator.
- **♥ Support Mint** opens the Patreon page of the studio in your browser. It stands in the
  start window, in Settings, in the tools and in the Help menu of the Ghidra-style windows.
- Pseudo-C shows the code after a breakpoint when Mint can follow it to a return.
  The `op_breakpoint()` marker explains when execution can continue.
- On 32-bit ARM, Pseudo-C marks calls where two registers can hold either one wide argument or two separate words.
- Comparing versions recognises moved linkage stubs on AArch64 and RISC-V when they keep the same binding.
- Windows x64 calls through a recognised Control Flow Guard dispatch slot show the callback and its arguments.
- **Stop** now also ends a search, a script, the reading of a slow document and an edit that analyses the program again.
  An edit that you stop leaves the project as it was.
- Before Mint opens a program it checks whether the device has enough memory for it, and says so when it does not.
- Long listings and large graphs are shown page by page in the tabs.
- An edit is refused when the program has changed since you opened its dialog. The dialog names the instruction set and
  what the edit affects.
- The Ghidra-style windows use the code font and size from the settings, and **Edit** has the line **Settings**.
- Help has four new pages: partial Pseudo-C, evidence, saving and backups, and limits.

## 0.10 Preview — 2026-12-28

Tag `0.10-preview`, `versionCode` 10. Work on roadmap phases C and D goes on; 82 of
118 tasks are closed. Open findings are in [Known issues](known-issues.md).

- The start screen is a list of projects. **New project** makes one for a program and asks for its name; a program can
  have several. **Open file** opens a program or a project file. The list shows format, processor, size and state, and it
  searches, sorts, renames, copies, shares and deletes. See [Projects and their files](projects.md).
- Every project has a file of its own, `Documents/Mint/<name>.mintproj`, with the program, the edits and the finished
  analysis. Mint writes it after the analysis and when you leave the program. The project opens from it without a new
  analysis, also on another device with the same version of Mint. Projects of 0.9 get their files when the list is shown
  for the first time. 0.9 cannot open these files; **Back up complete project** still writes a file that it can.
- The workspace can share the project too: **Workspace tools → Project & files → Share project** in the tabs, **File →
  Share Project…** in the Ghidra-style windows, which also have **Save Project** (`Ctrl+S`).
- A project is open in one window at a time: a second one takes it over with all edits, and the first one closes. Before,
  two windows with the same project could undo each other's edits without a word.
- Raw code: the dialog names what is wrong with an address, next to the field.
- Recovered C is compared with its source for AArch64 and x86-64 at five
  optimization levels. This fixed wrong output for `tbz` targets, `imul` flags,
  16-byte stack stores, SSE comparisons, float locals and loops that start at
  the function entry.
- Common vector and floating-point instructions are lifted.
- A call that never returns (`abort`, a stack-guard failure, a function without a
  normal exit) ends its path. A tail branch behind a restored frame is shown as a
  call and return. Labels of a computed `goto` no longer split their function.
- Hard-float ARM declarations place `f32`, `f64` and small aggregates of them in
  VFP registers. x64 Windows functions without a prototype use the Windows
  registers instead of the System V ones.
- `f(g(x))` no longer loses or repeats the inner call when its result stays in the
  argument register.
- ARM `d8`-`d15` keep their values across a call. Big-endian AArch64 `ld1`/`st1`
  use the right byte order. RISC-V bit-manipulation instructions are lifted.
- Jump tables are recovered on all native architectures and in ELF, PE and Mach-O,
  not only in two AArch64 and x86-64 forms.
- Loops, early returns, `&&`/`||` conditions, `break`, `continue` and shared `switch`
  tails are written as C statements. On the measured sample `goto` dropped from 1173
  to 133. Labels stay only where a `goto` needs them.
- Signatures without a declaration now cover stack and floating-point arguments, spilled
  values, floating-point and second result registers and variadic bodies. Parameters that
  the old analysis invented for callers are gone.
- Large x86-64 libraries with a jump table inside an exception handler reopen from the
  saved analysis.
- Calls of functions without a declaration no longer lose arguments. Mint takes them from the code of
  the called function, from a library contract or from what is written for the call, and says which.
- A function without a declaration shows what it returns: nothing, a word, a `float`, a `double` or a vector.
  Before, a function that returns its own argument or the result of its last call could be shown as `void`,
  even with the status `complete`.
- Calls of imported functions through the import table have the name, the declaration and the library contract
  of the import, in PE files, in Mach-O and in ELF files built with `-fno-plt`.
- Callbacks, handlers and entries of function pointer tables are listed as candidates when nothing else names
  them. In ELF files without unwind tables the labels of a computed `goto` are no functions any more.
- x86-64 programs without symbols show more functions. One that only its address leads to was missing when it clears a
  register such as `r14d`. In stripped Lua without unwind data Mint finds 665 of 691 functions, before 650.
- Windows x64 and ARM64: a small function that only a table names is a function of its own, also when another one ends
  with a jump to it.
- ARM libraries without symbols show more functions, because Mint reads their unwind table.
- In files with both ARM and Thumb code, a function without a name is read in its own mode.
- x86: reads through `fs:` and `gs:` include the base of the segment. Before, the stack guard looked like a read
  from address `0x28`. One unusual operand no longer stops the Pseudo-C of a whole function.
- Functions that jump into the middle of an instruction keep all their paths.
- Obfuscated programs: long chains of computed jumps and calls are followed and read as straight code. Before,
  one function with eight such jumps in a row left the computed jumps of the whole program unresolved. A jump with a
  condition that never changes has one way, so the bytes that it skips are not read as code.
- Interpreter loops with a computed `goto` are shown to the end. The labels of the table are the cases of a `switch`,
  marked as possible targets when nothing proves the list. The interpreter of Lua grew from some 100 lines to 9,000 and more.
- A `switch` whose compiler knew that no other value can come, as in the `match` of Rust, shows its cases on all
  architectures. They are marked as possible targets, too. Before, only ARM and Thumb code had them. In x64 code by
  Microsoft's compiler they are still missing.
- macOS programs: the table of a `switch` is no longer listed as a function.
- The line `OLLVM findings` no longer stands above ordinary code. Mint describes what it sees instead: a choice that
  nearly every way leads back to, a condition that never changes, a loop without an end.
- 32-bit ARM libraries: a function that ends by calling an import shows that call with its arguments, and a call of
  `exit` ends the path. Before, Pseudo-C stopped at the piece of code that the linker puts in front of the import.
- Where a linker moved an instruction or a jump because of a fault of the Cortex-A53 or Cortex-A8, Pseudo-C goes on.
  Before, a function ended there when the file had a symbol table.
- A call no longer shows what the call in front of it left in a register as an argument, and a call of a `void` function
  no longer seems to return something.
- Values that stay in a register while another function of the same file runs are shown, as GCC compiles them at `-O2`.
  Before, they could be `op_undefined()`.
- ARM code in a mostly Thumb library is listed as ARM code, and shifts by a number are written as shifts.
- 32-bit ARM: strings are shown as strings. In Lua 609 lines show one, before 6. A `switch` with a table of distances,
  as `tbb` uses it, and the `switch` of GCC have their cases. Neighbours with the same condition are one `if`.
- The code behind a call that never returns is not read any more when functions are searched. It often consists of
  constants. A function without a symbol that ends with a jump to another one ends there, and no longer shows the
  parameters and the code of that function too.
- Instructions that always stop a program, such as `brk`, `udf` and `unimp`, end the path.
- The header of a function without a declaration names the parameters that its calls show, with stack parameters
  on 32-bit x86 and without registers that are only saved. A name given to a stack parameter appears in the header.
- 32-bit Windows: calls of functions that remove their own arguments, such as the WinAPI, show these arguments, and the
  stack variables behind the call are right. So are those of functions with a large local array or with `alloca`.
- A function that ends with a jump to another one keeps the arguments on the stack that it leaves to it, in its header and
  at its calls. 32-bit Windows programs call functions of other DLLs like this, and the calls had no arguments. Where nobody
  knows how many there are, the text says so.
- A function whose last step is a call of a virtual method or a callback shows this call with its arguments and returns
  its result. Compilers write a jump there, and Pseudo-C stopped at it. A `switch` beside such a call is proven again.
- The pieces of code through which a library calls its own functions show the name and the arguments of the function.
- Parameters that only an atomic operation reads, or whose value two calls share, are in the header and at the calls.
- 32-bit x86: Pseudo-C no longer computes the stack pointer for a call whose arguments it shows.
- x86: string instructions such as `rep movs`, `leave`, flags, bit strings, BMI and more vector instructions are shown
  as code. Before, Pseudo-C stopped there.
- x86-64: a 32-bit `cmpxchg` leaves the upper half of the register alone that it does not write.
- A choice between two equal values, or one whose condition was already tested, is not shown any more.
- 32-bit x86: floating-point code for the x87 is shown as calculations with 80 bits. Before, it had no model.
  Position-independent code keeps its jump tables also when their address waits on the stack.
- 32-bit x86: a call shows its arguments as values. Before, it showed the places on the stack where they lie.
- Calls of `printf` and similar functions show every argument that the format names, with the strings among them. A
  function that hands on its own parameter behind a format has it in its header.
- A call of a function that Mint does not know says when it can have more arguments than are shown, for example when a
  parameter of the calling function goes on in its register.
- Mach-O and older ELF libraries: strings and tables in the segment with the code are data, no longer functions.
- Strings with a colour for the terminal are shown as strings.
- 32-bit ARM and x86 libraries: functions that only their own file calls show their `float` and `double` arguments and
  results. RISC-V functions that calculate with numbers show the result, and a `float` is no longer a `double` there.
- Vectors and the `long double` of Android have their full width in headers and calls. `...` in a header stands only for
  a list of arguments.
- A call of an unknown function no longer returns a `double` that nobody uses. On x86, registers that the program sets
  to zero are zero in Pseudo-C, no longer `x ^ x`.
- 64-bit results on 32-bit targets, and 128-bit results elsewhere, are one value. Before, the upper half was
  `op_undefined()`.
- A function that ends in a call that never returns on one path still shows the result of its other paths.
- A project that is opened again shows every function entry with the same state as right after the analysis.
- The command line tool lists the callers and callees of a function: `xrefs ADDRESS`.
- Windows programs with a large `SizeOfHeaders` open with a warning instead of being refused.
- Strings on AArch64 are shown as themselves, not as another string plus a distance.
- Strings of 16-bit characters, as Windows programs use them, are shown as `u"..."`, and strings in UTF-8 with their
  letters. Long strings are no longer cut after 200 characters without a word. The list of strings has all of them,
  and the command line tool prints it: `strings`, or `strings ADDRESS` for one function.
- DEX: the listing has one row for each instruction, with the name of the called method and the text of a string.
  Before, it had one for every two bytes. Pseudo-C knows the result of a method, its numbers, branches and `switch`.
- The workspace has a second look, **Ghidra-style windows**, for people who know Ghidra: Listing and Decompile
  side by side with one selection, Symbol Tree with imports, exports, labels and namespaces, the menus, the
  context menus and the default keys of the CodeBrowser. **Workspace look** switches to it and back; the tabs stay
  the default. See [Coming from Ghidra](from-ghidra.md).
- Every one of these windows explains itself: the question mark in its title, or `F1`, tells what the window shows,
  what it is for and how to read it, with an example. The same texts are in [What each window shows](windows.md).
- **Memory Map** and **Memory Writes** are tables in a window. A touch on a row goes to its address, and the row of the
  current address is marked. Memory Map was a dialog before.
- In Ukrainian the Ghidra-style windows have Ukrainian names, and so have the Console, the comments above the code in
  Decompile and the reasons for an incomplete result.
- Declared stack parameters that a function changes or passes by address keep their value. An
  argument that depends on the path to the call is no longer taken from one of the paths.
  Tail calls with floating-point, stack or aggregate arguments are shown as a call and return.
- Pseudo-C is less than half as long. Flag arithmetic is written as a comparison, and casts and
  temporary variables that change nothing are gone.
- Generated names say where a value comes from: `v1c` is computed at function start + 0x1c and
  `j40_x0` is `x0` where paths join at + 0x40. Edits elsewhere do not renumber them.
- A tap on a Pseudo-C line opens the instructions of that line. Where only the basic block is
  known, Mint says so.
- Names given to local variables survive edits elsewhere in the function.
- Names and types that 0.9 gave to local variables are found again when a project is opened. The Log says which ones are not.
- Local variables take their names from DWARF when their place is known.
- Mint lists the structure layouts that a function uses through a pointer. An accepted one
  becomes a type, and its fields appear in Pseudo-C.
- Source lines from debug information open in a folder that you choose, also for inlined calls.
- DWARF 2 to 5 is read for all supported ELF architectures, with inlined calls and split data.
  PDB types show bitfields and method prototypes. C++ tables show `this` adjustments and the
  tables used during construction.
- ELF libraries without a section table keep imported function names, the exact symbol list and
  unwind function starts. Mach-O calls to imported functions show the name of the function.
  Forwarded PE exports name their target; ARM64 PE exception handlers are read.
- Damaged debug or unwind tables no longer cut functions short and always come with a reason.
- Position-independent i386 functions are no longer cut off after the instruction
  pair that reads the program counter.
- [`mint_pseudo_c.h`](mint_pseudo_c.h) defines the helper names, so a complete
  report compiles.
- Hardening campaigns, release builds and the release-candidate gates.

## 0.9 Preview — 2026-12-21

Tag `0.9-preview`. Roadmap phase B (integrity and correctness) closed; see the
[phase B gate report](../../quality/releases/phase-b/report.md).

- Project backups are verified end to end: an interrupted or truncated archive
  is refused on restore, a killed restore never leaves a half-adopted or
  phantom project, and provider failures (denied access, full destination,
  I/O errors, dropped bytes) report exactly what the destination holds.
- Patched-binary, Pseudo-C report and version-tracking exports stage the data
  first, sync and read back the written document, and restore a replaced
  file's previous content when the write fails.
- Saved edits survive a real Android low-memory kill, background, rotation and
  activity recreation; an unconfirmed dialog is discarded on restore.
- Native patched export publishes atomically on Android.
- Host builds detect sources changing during a build; the historical
  `fieldBase` crash was traced to such a mixed build and is now guarded.
- Project qualification baseline, defects register and per-cell support matrix
  with machine-checked statuses.
- User documentation (this tree).
- Annotation transfer against a second Program now previews every row with the
  confirming function pair and its evidence, separates conflicts (occupied
  target, ambiguous address with all candidates, duplicate destination,
  unproved identity) from applicable rows, and applies as one transaction with
  an undo receipt. Names and comments/bookmarks need a proved instruction;
  prototypes need both entries proved. Types and patches previously never
  transferred — they now do, only under their own proof: the whole-plan type
  library requires every confirmed entry proved, a patch an anchored neighbour
  and byte-identical original bytes. On an approximate pair a name is offered
  and taken only with `--accept-candidates`.

## 0.8 Preview — 2026-11-28

Tag `0.8-preview`. Development baseline for the 1.0 qualification.

- Host Capstone built as position-independent code.
- RISC-V A/F/D lifting, FMA, `fflags`/`frm`/`fcsr` handling and NaN boxing.
- ARM/Thumb VFP and integer NEON coverage with predicate preservation.
- AArch64 LSE and x86 LOCK atomic memory operations through IR/SSA.
- All-path reaching-store evidence; bounded transitive call memory effects and
  recursive SCC fixed points.
- AArch64 cross-call pointer/layout observations.
- PE32/PE32+ Microsoft RTTI/vtable evidence, PDB OMAPFROM and C13 source mapping.
- Headless JSON export status fix for missing functions (BLK-01).

## 0.7 Preview — 2026-11-22

Tag `0.7-preview`.

- Big-endian AArch64 ELF64 loading, analysis, DWARF, archives and patching.
- Batch runner with checkpoint/resume; comparison/version tracking;
  annotation merge tool.
- Trusted plugin SDK ABI2, isolated Android plugin command, external debugger
  (RSP/DAP) with explicit image mapping and module lists.

## 0.6 Preview — 2026-11-21

Tag `0.6-preview`. The measured baseline for production planning; see the
[baseline report](../../quality/releases/0.6-preview/report.md).

- Everything from 0.5 plus deterministic user boundaries, unwind/relocation
  function roots, dependency-scoped patch reanalysis.
- First complete production-contract and matrix draft; first corpus.
- Known at release: embedded revision did not match the tag (BLK-05).

## 0.5 Preview — 2026-11-15

Tag `0.5-preview`.

- Program overlay correctness, transactional edits, session undo/redo.
- Portable `.mintproj` archives, derived analysis snapshots, code/data listing,
  search and references.
- DWARF/PDB evidence, Itanium/Microsoft RTTI inventory, signature libraries.
- Lua scripting, headless DSL, patch assembler.

## 0.4 Preview — 2026-11-10 (untagged)

Version 0.4 shipped untagged; `update_0_4.md` is its record.

- MintIR with explicit flags, SSA, AST structuring, pseudo-C.
- Seven ISA modes, PE and Mach-O containers, explicit raw mappings.
- Type manager, widespread native coverage, early switch recovery.

## 0.3 Preview — 2026-10-04

Tag `0.3-preview`.

- Native reverse-engineering platform rather than a simulator, with GPL-3.0
  licensing and the Mint icon.

## 0.2 Preview — 2026-08-12

Tag `0.2-preview`.

- Whole-program views and broader lifter coverage.

## Version and build identity

`versionName` is `0.11 Preview`, `versionCode` 11, application id `com.ccs.mint`,
minimum API 26. Artifacts embed the source revision in
`META-INF/version-control-info.textproto`; the 0.11-preview artifact carries the
`0.11-preview` tag commit.

## Reading a changelog entry against support

A feature listed here can still be experimental or unsupported for your format.
Only the [support matrix](support-matrix.md) has statuses, and only its
`production` cells are required for 1.0.
