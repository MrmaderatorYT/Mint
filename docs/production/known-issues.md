# Mint 0.6 Preview · P0/P1 register

Baseline revision: `d607c10a886c37fc94cc9bf64aeddaec77a6a920`. All entries below are open on that revision. The [baseline report](../../quality/releases/0.6-preview/report.md) records the positive and negative runs. Classifications use the [production roadmap](../../now-to-production-roadmap.md).

**0.8 Preview update.** BLK-01 is fixed in the decompilation path. An unknown function address retains the `error` diagnostic and returns exit 1. The batch report records `status: failed` and `analysis_status: error`. Partial decompilation remains usable and explicitly labeled. See `headless_script` and `headless_batch` in CTest.

**0.9 Preview update.** BLK-07 was observed during the [first physical-device performance run](../../quality/performance/pixel-7a.md).

**0.11 Preview update.** BLK-31, BLK-42 and BLK-100 to BLK-102 are fixed. Open are BLK-105 and BLK-106.

**0.10 Preview update.** What this page calls fixed in the development tree is fixed in 0.10 Preview. Open on that revision are BLK-31, BLK-42, BLK-100 to BLK-102, BLK-105 and BLK-106.

**1.0 qualification update.** BLK-02 and BLK-03 are fixed in the development tree. The sanitized host probe now counts every function origin and passed on the r28c AArch64 C++ library. The full JVM JNI run passed, including 236 platform checks with localhost loopback. BLK-04 is fixed with a reproducible stock-NDK recipe and four sanitized big-endian suites. The documented ABI boundary for BLK-06 now distinguishes Windows x64 prototype storage from PE32+ ARM64 loading.

**BLK-07 is fixed in the development tree and measured on a device.** Indirect jumps inside a landing pad were decoded but neither counted nor followed, so the saved function disagreed with its own instructions and every reopen fell back to full discovery. The handler walk now treats them like any other indirect jump. On the host (ASan build) the r28c x86-64 library reopens in 8.8 s with `mode=restored`, before 27.2 s with `mode=full`; functions, switches and incomplete bodies are equal. Regression: `real_exception_metadata` (`exception_fixture_switch`). Older checks compared only the output of the two modes, not which mode ran. On a Galaxy Tab S5e with 3.7 GB RAM the x86-64 library reopens in 4.5 s and the AArch64 one in 3.1 s, both with `mode=restored`; 0.9 takes 19.5 and 8.4 s there. The roadmap asks for 10 s for files of this size, on a stronger device. See the [record](../../quality/performance/sm-t720.md).

**BLK-11 and BLK-12 are fixed in the development tree.** A call of a function without a declaration shows the arguments that the code of the callee uses, a library contract counts or the caller writes for it, and the report says which; see the [ABI contract](abi-binding-contract.md#calls-to-a-function-without-a-declaration). An address that `adrp` and `add` put together is one constant, so its own string is shown. Regressions: `call_signatures`, `call_arguments`, `string_addresses` and `expression_reduction`. BLK-15 to BLK-19 were found on the way.

**BLK-20 to BLK-25 come from a comparison with Ghidra on Windows and Linux programs.** Each one was reproduced again with small files of known content. The compared programs belong to others and are not in this repository.

**BLK-20 to BLK-25 are fixed in the development tree.** The rules and their limits are in the ABI contract: [results](abi-binding-contract.md#result-of-a-function-without-a-declaration), [imports and jumps](abi-binding-contract.md#transfers-that-leave-a-function) and [functions known by address](abi-binding-contract.md#functions-that-only-their-address-leads-to).

- **BLK-20.** The header, `return` and `prototypes` use one answer, taken from the last instructions that write a result register. A `void` function can still show a value when that register holds something it stored; the opposite, a hidden result, is left only for code that never touches the register. Regressions: `function_results`, `call_signatures`, `library_contracts`.
- **BLK-21.** Blocks follow their own instructions, and a block starts where two decodings meet. `cmpxchg` without `lock` has a model. Regression: `overlapping_code`.
- **BLK-22.** Such a file opens with a warning. Regressions: `container_matrix`, `exception_metadata`, `pe32`.
- **BLK-23.** A call through a slot that only the loader fills is a call of that import. A pointer variable of the program is no such slot, also when it starts with the address of an import; library contracts were wrongly applied to calls through it before. Not solved: the stack behind imports that remove their own arguments (BLK-10) and a call that two paths give different imports. Regressions: `import_slots`, `library_contracts`.
- **BLK-24.** Each form has its address or is reported as an instruction without a model. A second defect was found here: the base of `fs` and `gs` was left out of every address, so `fs:[0x28]` was shown as `*(uint64_t*)0x28` with the status `complete`. It is now `*(uint64_t*)(in_fs_base + 0x28)`. Regressions: `native_isa`, `floating_atomic`.
- **BLK-25.** Code addresses that a known function hands on, and words that the loader corrects, become candidates. In ELF files without unwind tables the labels of a computed `goto` are no functions any more. Not found: tables of pointers in images without relocations. Checked against the symbols of Lua without unwind tables: 663 of 693 functions for ARM and 659 of 718 for Thumb, before 512 each, and nothing invented, before 85 labels. Nearly all others are reached only by a jump or by nothing. A second defect was found here: after reopening a project some entries had another state than in the fresh analysis, 15 functions of Lua for RISC-V `tail-exit` instead of `proven`. Both use one derivation now, and code behind a call that does not return no longer counts as a way into the next function. Regressions: `address_entries`, `function_origin`.

BLK-26 to BLK-31 were found on the way.

**BLK-30 is fixed in the development tree.** A computed jump or call is answered while the function is walked, from at most 32 instructions right before it. The proof over all paths of the function checks the answer, so a chain no longer takes a pass for each step. A function that still changes after two passes is finished alone.

- **Budget.** Eight passes over the program happen whenever they are needed, and up to 64 while they decode and prove fewer than 4,000,000 instructions. Functions that are finished alone get 250,000 instructions each and 1,000,000 together. What still changes then stays unresolved with its reason, a warning names the functions, and up to eight more passes confirm the rest. Such an analysis is made again when the project opens.
- **What else changed.** A jump with one known target is written as straight code, without `switch` and `goto`. The targets of a jump stay when only some other way to it is unknown; the text keeps the `switch` and stops at an unknown value. The AArch64 sweep no longer takes the few bytes that such a jump skips for a function.
- **Measured.** A file with a chain of 1000 jumps takes four passes, as many as one with a single jump. A chain in which every step needs the whole function is closed up to 200 steps; one of 1000 stays open, and the functions next to it do not. A generated AArch64 file with 153 obfuscated functions was shown with 604 functions, 499 of them incomplete; now there are 160, and the only incomplete one ends at a jump that nothing in the file answers. The work fell from 100 to 17 billion instructions. In the obfuscated program of BLK-21, 24 of 286 functions end at an unresolved jump, before 104 of 264. The text of 14,439 functions in 14 libraries is the same as before, byte for byte.

Regressions: `computed_chains`, `computed_chains_generated_c`. BLK-32 and BLK-33 were found on the way.

**BLK-18 and BLK-28 are fixed in the development tree, and so is BLK-34, which was found on the way.**

- **BLK-28.** A computed jump whose only possible target lies outside of the function is a jump to that target, for the
  pseudo-C, the arguments, the memory model, the proof that a call does not return and the cross-references; see
  [transfers that leave a function](abi-binding-contract.md#transfers-that-leave-a-function). In a file without symbols
  the pieces of the linker belong to the function in front of them, so its call names the import itself. An import stub of
  a 32-bit ARM file is ARM code, whatever the code around it is; before, such a jump was refused there. In stripped Lua for
  Thumb 49 functions no longer end at `Unresolved indirect transfer`, and five more are found by their address.
- **BLK-18.** A function is decoded in the mode of its entry, and the listing, the assembler, breakpoints and declarations
  use that mode for every instruction of it. An address where a function starts belongs to that function, also when a
  neighbour ends with the same code: `ir`, `cfg` and `xrefs` showed the neighbour, `decompile` did not.
- **BLK-34.** ARM code can write a constant together with a rotation, as `add r12, pc, #0, #12`. The rotation was taken for
  the constant. Every import stub of the Android linker has such instructions, so the pseudo-C of `free@plt` read the
  slot of `malloc`. The names of the imports come from the loader and were right. A shift by a number is written without
  conditions now, `a_r0 << 1` instead of `0x0 ? a_r0 : (0x0 ? 0x0 : (a_r0 << 1))`.

Regressions: `linker_thunks`, `native_isa`. BLK-35 was found on the way.

**BLK-16 and BLK-19 are fixed in the development tree, and so is BLK-36, which was found on the way.** The rules and
their limits are in the ABI contract: [headers](abi-binding-contract.md#header-of-a-function-without-a-declaration) and
[results](abi-binding-contract.md#result-of-a-function-without-a-declaration).

- **BLK-16.** The header is written from the same signature as the calls. Stack parameters have a name, registers that
  are only saved are gone, and a floating-point value that a function only hands on has the width that the last function
  gives it. When something else can be a parameter too, the text says so. In stripped Lua, headers and calls name a
  different number of parameters for 4 of 462 called functions on AArch64 (before 36), 9 of 313 on ARM (52) and 6 of 328
  on 32-bit x86 (327); in googletest for 24 of 395 on AArch64 (77) and 23 of 394 on x86-64 (121). Most of those left have
  a parameter that they never use, which only their calls show, or hand arguments to a function that nothing names. On
  32-bit x86, four functions of Lua show `eax` as a parameter because one path leaves it alone.
- **BLK-19.** A result in two integer registers is one value, `uint64_t` on a 32-bit target and `__uint128_t` elsewhere.
  In Lua all 12 functions with such a result are found on ARM and all 10 on 32-bit x86, 11 of 12 on Thumb. One function
  that returns nothing, `luaL_checkversion_`, is shown with one on ARM and Thumb. In 14 libraries `op_undefined()`
  stands in 12,402 places, before in 31,791.
- **BLK-36.** A function that returns a value on one path and jumps to a function that never comes back on another, as
  `return luaL_error(L)` does, was shown as `void`: that a call does not return was read as if it returned nothing. Lua
  had 14 such functions on ARM, 22 on 32-bit x86 and 17 on RISC-V. A second cause was found here: a result mixed with the
  address of a local variable, as in `luaL_makeseed` on 32-bit x86, was taken for the number that guards the stack frame.

Regressions: `call_arguments`, `call_signatures`, `function_results`, `library_contracts`, `local_variables`. BLK-37 was
found on the way.

**BLK-17 is fixed in the development tree.** When a project of 0.9 is opened, each function with saved names is rebuilt
as 0.9 saw it. The fingerprint in the project proves that the result is right, and every name goes to the variable that
the same instruction defines now. The rules are in the
[migration policy](migration-policy.md#names-of-local-variables).

- **Measured.** Of the functions that 0.9 could show and that still exist, these are recognised: in stripped Lua all 916
  on AArch64, 771 on x86-64, 1503 on 32-bit x86 and 882 on RISC-V, 465 of 467 on ARM and 450 of 454 on Thumb; in
  googletest 1063 of 1065 on AArch64 and all 977 on x86-64. A project with one name in each of 313 functions of the
  AArch64 `libc++_shared.so` was made after that: 312 are recognised and 292 names are carried over, which adds 1.1 s to
  the opening on the host.
- **What is lost.** In a recognised function 83 to 98 % of all variables still exist. Most of the others are registers
  that a call may change and nobody reads, and steps of expressions that are written in a shorter way now. The Log counts
  the names that were not found and lists the functions; they stay in the project.
- **Labels.** 0.9 listed the labels of a computed `goto` as functions of their own. Since BLK-27 was fixed they belong to
  the function around them, and names given there are carried over to it. Most labels of `luaV_execute` never had one,
  because 0.9 refused names in a function whose code goes on in front of its start.
- **Functions that began too late.** On AArch64 0.9 began some functions at the instruction that makes the frame, and on
  32-bit x86 behind `call next`: 126 of 1019 functions in Lua for AArch64, more than 500 of 1594 for 32-bit x86. A name,
  prototype or comment given there was attached to an address inside the function. It moves to the start now.

Regressions: `release09_names`, `analysis_depth`, `call_signatures`.

**BLK-27, BLK-32 and BLK-33 are fixed in the development tree, and so is BLK-38, which was found on the way.** The rules
and their limits are in the ABI contract, in [jumps inside a function](abi-binding-contract.md#jumps-inside-a-function).

- **BLK-27.** The labels of a table without a limit are cases of a `switch` that says that the list is not proven.
  `luaV_execute` of stripped Lua has all its 85 labels on six targets, in 9,000 to 17,000 lines; before, the text ended
  after some 100 lines. A function that only code behind a label calls is a proven call target now. Three more defects came up in such large functions. A loop that counts down never settled, so the analysis of the
  whole function ran out of its budget. A number that the function used itself was shown as its result when a call
  without a result stood in front of the return. On 32-bit x86 a parameter could be declared twice.
- **BLK-32.** Of 160 functions in the generated x86-64 file 1 is incomplete, before 44. The 14 measured libraries have 116
  such jumps in 98 functions, most of them in OpenMP for x86-64; all were compared with the instructions in front of
  them. The interpreter ran 36,000 random sequences of instructions for each of six targets and found no wrong decision.
  An `if` without anything in it is left out now.
- **BLK-33.** The index may stand in the lower part of the register. Tables of bytes, half words and words are covered.
  A table in a function with another open jump shows its cases, marked as a list that is not proven.
- **BLK-38.** The first lines of a text said `OLLVM findings` for ordinary code: every `xor eax, eax` and every `switch`
  counted as one. Now they describe three shapes and name the places: a choice that nearly every way leads back to, a
  condition that never changes and a loop without an end. An interpreter has the first one too, and the text says that.
  It stands above 11 of 691 functions of Lua for x86-64, before above 422.

Regressions: `address_entries`, `switch_matrix`, `decided_branches`, `computed_transfers`, `control_flow_ast`,
`function_results`, `call_signatures`, `release09_names`, `feature_demo`.

**BLK-14, BLK-15, BLK-29 and BLK-35 are fixed in the development tree, and so are BLK-39 to BLK-41, BLK-43 and
BLK-50 to BLK-52, which were found on the way.** The rules and their limits are in the ABI contract, in
[jumps inside a function](abi-binding-contract.md#jumps-inside-a-function),
[transfers that leave a function](abi-binding-contract.md#transfers-that-leave-a-function) and
[instructions under a condition](abi-binding-contract.md#instructions-under-a-condition).

- **BLK-14.** The search for functions itself stops behind a call that never returns, so constants behind it are not read
  as code. Tables of distances are read behind the jump that uses them, in ARM and in Thumb code. In stripped Lua 147 of
  878 functions are incomplete on ARM and 147 of 879 on Thumb, before 236 and 235. 133 of the rest are stubs of imports,
  whose target only the loader knows. In eight ARM and Thumb builds 67 of 32,470 calls showed fewer arguments than their
  declaration and none showed more. 24 of them were BLK-47. Tables in read-only data followed with BLK-44.
- **BLK-15.** A word that the program cannot change is shown as its value. In stripped Lua 609 lines show a string on ARM
  and 601 on Thumb, before 6 on both; on AArch64 it is 707.
- **BLK-29.** Not only wrappers of variadic functions were concerned. In each stripped ARM and Thumb build of Lua 102 to
  145 functions owned the code of another one that they end with a jump to, with its arguments and variables. AArch64
  code without unwind data had it too. Now none does.
- **BLK-35.** Neighbours with the same or the opposite condition are one test in the text, and a function can end in one.
- **BLK-43.** The table of GCC is a `switch` with proven cases, whether its rows are addresses or branches.
- **BLK-50.** A function that runs on into the next one, as hand-written code does, ends with a call of it.
- **BLK-52.** Of a function behind the linkage table of its own library Mint assumes that it never returns only when one of
  its callers shows it, because another library can replace it.

Regressions: `no_return`, `open_tables`, `leaving_jumps`, `conditional_code`, `string_addresses`, `call_arguments`,
`decided_branches`, `switch_matrix`, `import_slots`, `expression_reduction`, `program_cache`.

**BLK-10 and BLK-13 are fixed in the development tree, and so are BLK-53 and BLK-54, which were found on the way.** The
rules and their limits are in the ABI contract, in
[transfers that leave a function](abi-binding-contract.md#transfers-that-leave-a-function), in the
[memory model](memory-effect-model.md#jump-tables-on-32-bit-x86) and in
[the registers of the x87](semantic-suite.md#the-registers-of-the-x87).

- **BLK-10.** Mostly no declaration is needed: the code around a call shows how many bytes the callee took. In eight
  builds of a sample DLL all 272 numbers that Mint calls known are right. It assumed 29 more, which are right too, and
  left 3 open, where the text says so. In `libc++` for 32-bit x86 10,165 of 10,411 calls are known and the rest assumed.
  The bytes also say which arguments the call has, so a WinAPI function shows them all.
- **BLK-13.** In Lua the memory model applies to 890 of 895 functions, before to 794. x87 instructions calculate with 80
  bits: 158 small cases run on the processor, in the interpreter and as recovered C with the same results. The interpreter
  loop of Lua has no open jump any more, except that its own table is still a list that is not proven.
- **BLK-53.** The names that only the loader reads are no strings of the program.
- **BLK-54.** The helper is recognized by what it does. The recovered functions of eight builds run like their source.

The rules for calls without a declared callee need no declaration, but they prove a number only when the code around the
call leaves one. All samples come from clang; no program of Microsoft's compiler was compared with its source.

Regressions: `removed_arguments`, `stack_room`, `callee_cleanup`, `x86_instructions`, `float80_arithmetic`,
`memory_effect_rules`, `memory_effect_oracle`, `switch_matrix`, `machine_execution`, `function_results`,
`expression_reduction`, `string_addresses`, `call_signatures`.

**BLK-37 is fixed in the development tree, and so are BLK-56 and BLK-57, which were found on the way.** The rules and
their limits are in [the other x86 instructions](semantic-suite.md#the-other-x86-instructions).

- **BLK-37.** The instructions that compilers write without special options have a model. 598 small cases run on 24,697
  operands on the processor, in the interpreter and as recovered C with the same results. That covers string
  instructions, flags, bit strings, BMI1, most of BMI2, `movbe`, `cmpxchg8b`, `cmpxchg16b` and the vector instructions up to
  SSE4.2. What has no model is [listed](semantic-suite.md#instruction-inventory), AVX among it. `adcx` and `adox` were
  not compared, because this processor does not have them. The 32-bit `main` of GCC shows its two parameters.
- **BLK-56.** The four multiplications have a model, and functions with them give the results of their source.
- **BLK-57.** A call without a proven target makes the status `partial`. Only a branch without one can hide code.

Regressions: `x86_instructions`, `native_isa`, `floating_atomic_semantics`, `computed_transfers`, `indirect_flow`,
`machine_execution`, `semantic_differential`, `compiler_idioms`, `stack_analysis`, `stack_room`, `isa_inventory`.

**BLK-31 is fixed and verified on native x86-64.** When a 32-bit `cmpxchg` succeeds, the upper half of `rax` stays
intact unless the destination is `eax` itself. On failure the write to `eax` clears that half and a register
destination keeps all its bits.

- **What is checked.** The interpreter and the recovered C agree with a separate model on 225 inputs to six
  functions. The inputs include the reported [successful comparison](https://gitlab.com/qemu-project/qemu/-/issues/508)
  and [failed register comparison](https://community.intel.com/t/pseudocode-inconsistency-cmpxchg-assigns-a-register-destination-on-a-failed-comparison/145508)
  on x86-64. Both forms of `cmpxchg8b` now have a match with nonzero upper halves and a mismatch in each word.
- **Native verification.** On 2026-12-28 the [GitHub Actions run](https://github.com/MrmaderatorYT/Mint/actions/runs/52299514205/job/161742603700)
  at [`6e34dbd`](https://github.com/MrmaderatorYT/Mint/commit/6e34dbd720a158690ce4b2f4b8dc5e5100011406) used
  `--require-native` on an AMD EPYC 9V74 running Linux x86-64. The processor, model, interpreter and recovered C
  agreed on all 225 inputs. Memory with and without `lock` and a register destination each had 37 inputs, the
  accumulator as destination had 36, and each form of `cmpxchg8b` had 39. No input was skipped or unknown.
  `floating_atomic_semantics` passed in the same job. The [verification record](../../quality/qualification/blk-31-x86-64.md)
  lists the counts, source hashes and a separate AArch64 corpus build failure.
- **Text.** Code that reads only the lower half is as short as before. A choice between two values that are equal, or whose
  condition was already tested on the way, is not shown. This also shortened other code: of 14,446 functions of 14
  libraries 1,397 have another text, and all texts together lost 61,039 characters. No status changed.

Regressions include `floating_atomic_semantics`, [`x86_cmpxchg`](semantic-suite.md#the-other-x86-instructions),
`x86_instructions`, `expression_reduction` and `compiler_idioms`.

**BLK-26 is fixed in the development tree, and so are BLK-59 to BLK-61 and BLK-63, which were found on the way.** The
pseudo-C and the list of texts read a text by the same rules now.

- **Bytes.** A text is ASCII or valid UTF-8, has at least four characters and ends with a zero. Letters stand in the
  pseudo-C as they are. Characters that nobody sees, and those above U+FFFF, are written as `\u200b` or `\U0001f600`.
- **16-bit characters.** `u"..."` needs an even address, at least four characters and a zero word at the end, in the
  byte order of the file. Besides ASCII and signs there is only one more alphabet in it: Latin, Greek or Cyrillic.
  Numbers that only rise or only fall are a table, unless all of them are letters, digits or spaces.
- **Texts of one letter in a row.** `"a"` and `"b"` behind each other look like one 16-bit text. When the function also
  uses an address two bytes away or inside, the number stays.
- **Long texts.** A literal shows 1,000 characters. A comment behind it says how many more there are, and when it is
  used in the code the report says `A text is longer than what is shown.` Such a format does not decide how many
  arguments a call has.
- **Lists.** The list of texts has texts with a line end, with other letters and with 16-bit characters: 3,395 instead
  of 3,312 in the x86-64 `libc++` of the NDK, and 819 instead of 812 in Lua for AArch64.
- **Java.** Whatever a file has in place of a name or a text reaches the app as characters (BLK-63).
- **Limits.** Texts of 32-bit characters, such as `L"..."` on Linux and Android, and 16-bit texts in other alphabets,
  such as Chinese, stay numbers. So does a text of more than 65,536 characters in the pseudo-C. A row of one-letter
  texts is still shown as one text when the function uses only the first of them. In the list a 16-bit text can begin
  one character too early when a short text of bytes ends right in front of it. On 32-bit x86 a text behind a computed
  address stays a number.

Regressions: `string_addresses` compares 1,011 texts in 96 images: ELF for seven instruction sets, PE32 and PE32+, with
four levels of optimization. `native_loaders` has data that only looks like a text, and the forms of UTF-8. The JNI
probe opens a file with broken names.

**BLK-09 is fixed in the development tree, and so is BLK-62, which was found on the way.** A method of a DEX file is
read by one table with the length and the operands of every instruction. The listing and the IR both use it.

- **Results.** `return-void` has no operand in the IR, and the verifier accepts that for Dalvik. The operand of the
  other returns is the result of the method.
- **Model.** Moves, constants, the arithmetic of `int` and `long`, the four basic operations of `float` and `double`,
  comparisons, branches, both kinds of `switch` and calls have a model. An instruction without one takes away only the
  value of the register that it writes. The name of the instruction stands in the pseudo-C.
- **Checked against another tool.** The listing of five DEX files, three of them from the Android build of Mint, has
  the same instructions at the same places as `dexdump`: 840,839 instructions in 55,147 methods. Registers, numbers and
  targets were compared for 542,853 of them, and none differs.
- **Limits.** Arguments of calls are not shown, and a parameter of a method looks like a local variable. A handler of
  exceptions is left out of the pseudo-C, and the report says so. A `switch` with more than 256 ways has no model.
  Dalvik stays outside the scope of 1.0.

Regressions: `dalvik_methods`.

**BLK-64 is fixed in the development tree.** The form of 0.9 that Mint rebuilds to find old names (BLK-17) was another
one for some instructions, so functions with one of them lost all their names. It was found by comparing small pieces
of code with the release itself: 8,820 of single instructions and 1,460 whole functions from the C fixtures.

- **Results.** 59 of the single instructions and one function gave another fingerprint; now none does. They are
  `pause`, `cmpxchg` without `lock`, `loop`, shifts by a count in a vector register and short reads into a 32-byte
  register on x86; `bit`, `bif`, `mov` and `mul` with one element, and `orr` and `bic` with a constant on AArch64;
  `rrx` and writes to `d0` to `d7` or `s0` to `s15` on ARM and Thumb.
- **Measured.** In the OpenMP library of the NDK 1,943 of 2,129 functions are recognised on x86-64, before 1,864, and
  1,919 of 1,989 on AArch64, before 1,907. When 0.9 had named every variable in them, 620,881 names are carried over on
  x86-64, before 558,327, and 304,649 on AArch64, before 298,772. Nothing changed in Lua and googletest.

Regressions: `release09_forms` reads 3,497 of these pieces. Each place in the lifters that keeps the old form is needed
by one of them.

**BLK-48 and BLK-55 are fixed in the development tree, and so are BLK-65 to BLK-69, which were found on the way.** The
rules and their limits are in the ABI contract, in
[calls to a function without a declaration](abi-binding-contract.md#calls-to-a-function-without-a-declaration).

- **BLK-55.** A call shows the value that the last store in front of it wrote into the word of an argument. In stripped
  Lua for 32-bit x86 the calls had 8,401 reads of the stack, now 125.
- **BLK-48.** A literal format names the arguments behind it: how many there are, how wide they are and which of them are
  texts. The call shows exactly these, on every target and wherever they travel. A parameter that goes on behind a
  format is also in the header. Of 14,446 functions of 14 libraries 756 have a call that says that there can be more
  arguments, before 944; in stripped Lua for 32-bit x86 it is 23, before 121. No status changed.
- **BLK-65.** An unnamed argument has its place by the rules of the platform: RISC-V passes `double` in an integer
  register, Apple's AArch64 passes everything on the stack.
- **BLK-66.** In a segment that holds code and constants the section table says which is which. Texts are found there, and
  constants are neither functions nor targets of a jump. The loader does not read that table, so a part that holds the
  entry point, an initializer or a finalizer is code whatever the table says.
- **BLK-67.** The contract of a library function also holds when the call goes through a piece of code of the linker.
- **BLK-69.** Every parameter whose bits go into an argument on the stack is in the header.
- **Limits.** These calls still say that there can be more arguments: those whose format is not known, has numbered
  arguments such as `%1$d` or asks for a `long double`, and those that the compiler joined from calls with formats that
  ask for different arguments. On 32-bit x86 also a format that waits in the frame while a loop calls `printf`, and code
  without optimization that keeps the address of a parameter. In a file without a section table constants beside code
  are still taken for code.

Regressions: `format_calls` compares such calls with their source for eleven targets at four levels and runs the
recovered functions. `call_arguments`, `call_signatures`, `memory_effect_rules`, `expression_reduction`, `loader_depth`,
`native_loaders`, `string_addresses`, `analysis_depth`, `riscv_calling_conventions`.

**BLK-70 is fixed in the development tree.** It was found while the time for BLK-07 was measured. Mint goes over a program
again and again until a pass finds nothing new, and since BLK-30 there are more of these passes: five for the C++ library
of the NDK. Each of them decoded every instruction, decided every conditional jump and proved every computed call again.

- **Now.** A pass takes over what an earlier one found out, as long as everything that the answer was made of is the same:
  the bytes and the mode for an instruction; the instructions on the way for a decided jump; the instructions, the edges,
  the decided jumps and the entries behind the function for a proof. Nothing is kept beyond one analysis or in the project.
- **Measured.** User time of `mint_headless … summary` on a Mac with the options of a release, the best of five runs:
  1.9 s for the AArch64 library, before 2.9 s and 1.6 s in 0.9, and 2.4 s for the x86-64 one, before 3.4 s and 4.1 s in
  0.9. The pseudo-C of 14 libraries with 14,446 functions is the same byte for byte. On the
  [tablet](../../quality/performance/sm-t720.md) the first opening of the AArch64 library takes 8.1 s, and 7.5 s in 0.9.
- **Projects.** The debug data of a file were read twice when its project was opened. They are read once. On the same Mac
  the two libraries open again in 0.61 and 0.76 s, before 0.71 and 0.88 s.

Regression: `analysis_memory` asks each of these memories next to an analysis without one. `external_debug` opens a second
project of a file with debug data.

**BLK-58 is fixed in the development tree.** A call of a function that nobody knows shows what is written for this call
alone. What it leaves out was not mentioned. Now the call says that there can be more arguments when the next register
still holds a parameter of the caller, the result of the call in front or a value that something else reads as well, and
when every register is shown and a word was written on the stack. The rule is in the ABI contract, in
[calls to a function without a declaration](abi-binding-contract.md#calls-to-a-function-without-a-declaration).

Of 14,446 functions of 14 libraries 2,364 have a call that says that there can be more arguments, before 756. Nothing else
in their pseudo-C changed. In the eight libraries for AArch64 and x86-64 960 of 3,053 such calls are virtual calls of C++:
the object is needed to find the function, so it is a value with another reader. An argument that is only announced is
still not shown.

Regressions: `call_signatures`, and in `call_arguments` six functions that call something unknown for nine targets at four
levels, with and without symbols.

**BLK-46 is fixed in the development tree.** Mint reads the unwind table of 32-bit ARM programs. An entry that says how to
unwind is a function, and an entry that does not is a candidate when its code is complete. The rules, also the one that
tells ARM from Thumb, are in [the unwind table of 32-bit ARM](abi-binding-contract.md#the-unwind-table-of-32-bit-arm).

Checked against the symbols of three libraries of the NDK r28c for ARM, which Mint read without symbols: 2,366 of 2,415
functions of `libc++_shared.so` are found, before 2,281; 2,406 of 2,419 of the runtime of AddressSanitizer, before 2,349;
and 875 of 882 of the runtime of UndefinedBehaviorSanitizer, before 829. In each of them one more function is found that
has no symbol, and none is invented.

Limit: of the 3,840 entries of these tables 8 have no function. One is the end of the code. The other seven do not unwind,
and only another function leads to their code, so it is shown as a part of that function.

Regressions: `unwind_starts` links a library from three files, in ARM, in Thumb and in both, and compares it with its
symbols. `elf32` has damaged tables, the choice of the mode and patches.

**BLK-71 is fixed in the development tree.** In a file with ARM and Thumb code Mint read a function without a name in the
mode of the last named function in front of it, although the pointer to the function tells its mode. ARM code behind Thumb
code was read wrongly at the start of the program, in initializers and where a word of the data names it. In a library
that NDK r28c clang links from both, Mint showed two instructions of such functions instead of four to nine. Now
[the pointer decides](abi-binding-contract.md#the-unwind-table-of-32-bit-arm).

Regressions: `unwind_starts` has such functions behind a function of the other mode, and `elf32` has words with and without
the Thumb bit.

**BLK-44 is fixed in the development tree.** When the default of a `switch` cannot happen, nothing in front of the jump
compares the index, and nothing says how long the table is. Mint read such a table only right behind its jump, as ARM
and Thumb code has it. Now it reads the ones in read-only data, too. The cases go on up to the next address that
anything names, and the text marks them as a list that is not proven. The rules are in the ABI contract, in
[jumps inside a function](abi-binding-contract.md#jumps-inside-a-function).

- **Checked against the compiler.** Lua 5.5.1 was built with NDK r28c clang for x86-64, 32-bit x86 and RISC-V 64, in
  ten builds from `-O1` to `-Os`. 46 functions show such a `switch`. Behind them are 59 tables with 1,320 cases, and
  each has as many entries as the compiler wrote.
- **In the libraries.** Of stripped Lua 7 functions have such a list for x86-64, before 1; for 32-bit x86 it is 7,
  before 1, and for RISC-V 64 it is 5, before 1. The one from before is the loop of the interpreter.
- **Limits.** A table has at most 256 entries, and one of bytes or half words has to end exactly at an address that
  something names. Microsoft's compiler for x64 counts the table from the start of the image, so no instruction shows
  where it is. The same holds for 32-bit x86 code that does not show the address of its global offset table. In these
  two cases the jump stays unresolved. So it does in three functions of the RISC-V builds. They have vector
  instructions, which Mint does not model.

Regressions: `open_switches` builds seven functions for eleven targets at four levels, compares their cases with the
source and runs the recovered functions. `elf32`, `analysis_memory` and `native_loaders` have the ends of tables,
patches and saved analyses. `switch_matrix`, `arm64_guarded_switch` and `x86_pic_switch` have tables whose test of the
index is missing or proves nothing.

**BLK-72 is fixed in the development tree.** To Apple's linker the table of a `switch` between two functions looks like a
function, so the list of function starts names it, and Mint showed it as a proven function. Six libraries that this linker
made from the fixture of `open_switches`, for ARM64 and x86-64 and three optimization levels, have seven functions each. At
`-O0` for ARM64 Mint listed eight tables among them. Now each of the six has seven. A table that no jump uses stays in the
list, because nothing tells it from a function.

Regressions: `analysis_memory` has a small Mach-O file whose list names a table, also after a patch and in a saved
analysis.

**BLK-45, BLK-49 and BLK-73 are fixed in the development tree.** All three are about functions that only an address
leads to; the [rules](abi-binding-contract.md#functions-that-only-their-address-leads-to) are in the ABI contract.

- **BLK-45.** A word of an ELF file that the loader corrects has to pass the same tests as an address in the code, up
  to the first calls of its function. Constants, empty places and labels do not.
- **BLK-49.** A function without a frame that a word of a PE file names is a function of its own, also when another one
  ends with a jump to it.
- **BLK-73.** `xor r14d, r14d` counted as a use of the old value of `r14`, and so did a register that is only set on
  some of the ways to a place. Such code looked like a part of another function and was left out.

They were measured on 14 libraries without their symbols and unwind data: Lua for six architectures, and googletest,
`libc++`, the OpenMP runtime and compiler-rt for AArch64 and x86-64. These have 14,517 functions. Mint finds 14,074 of
them, before 14,053; in Lua for x86-64 it is 665 of 691, before 650. Words of the data name 2,806 of the functions, and
the tests keep each of them. A function that ends with a call that does not return was marked `data?`. Now it is a
candidate like the others.

Limit: 443 functions are still missing. Nothing in the files leads to 312 of them: no call, no jump and no address. 125
are only reached by a jump from another function and are shown as a part of it. The other six are named by a function
that is missing itself.

Regressions: `address_entries` has functions that clear a register, that set one on one way only and that end with a
call that does not return. `elf32` has words that name constants, empty places and code that uses a register of its
caller, also in a saved analysis and after a patch. `leaving_jumps` has the function without a frame, for x64 and
ARM64, and `analysis_memory` has a small Windows file with six pieces of code that are none.

**BLK-47 is fixed in the development tree, and so are BLK-74 to BLK-85, which were found on the way.** They are about
what functions hand to each other in registers, most of them about numbers, that is `float`, `double` and vectors. The
rules and their limits are in the ABI contract, in
[calls to a function without a declaration](abi-binding-contract.md#calls-to-a-function-without-a-declaration) and the
two sections behind it.

- **BLK-47.** On 32-bit ARM the numbers that a function gets in `s0` to `s15` are in its header and at its calls, also
  in a file with the soft-float convention. In eight ARM and Thumb builds of Lua 43 of 32,490 calls show fewer arguments
  than their declaration and none shows more. The 43 leave out parameters that the callee never reads.
- **BLK-74, BLK-78 and BLK-81.** A header has a result only where the last thing that a function leaves in the register
  can be one, and a number that it returns is not lost.
- **BLK-75.** `x ^ x` stood 936 times in the pseudo-C of six libraries for x86. Now it is zero, and an unknown value
  behind a call is no longer read there.
- **BLK-76.** An argument that a static function for 32-bit x86 only hands on is in its header and at its calls.
- **BLK-77 and BLK-79.** A number is as wide as the code uses it. In googletest, `libc++` and the OpenMP runtime for
  AArch64 and x86-64 84 of 94 numbers in the headers have the width that the C++ name of their function says, before 62.
- **BLK-80.** `...` stands only in the header of a function with a list of arguments, and there also for Windows on ARM.
- **BLK-82.** A call of a function that nobody knows has the type of what its caller reads. In googletest for x86-64 29
  calls of `operator delete` and 12 of `memcpy` were shown as if they returned a `double`, now none is. Of 14,453
  functions of 14 libraries 84 say that a register is read which the call can have overwritten, before 416.
- **BLK-83.** A number that can be one more argument has a line in front of its call, and the call says so. None of the
  14 libraries has such a call.
- **BLK-84.** A result in two registers is shown whole when one instruction loads both halves and frees the frame, and
  when the first half takes another way to its register.
- **BLK-85.** What one instruction loads together with another value is an argument as well. 33 functions of the 14
  libraries have such a call, 24 of them in googletest for AArch64.
- **Limits.** Code for x86-64 saves the whole register of any number around a call. A `float` or a vector that only
  waits there, or only goes on to a function nobody knows, shows as `double`. A `void` function can still show a result
  when it leaves a value in the register that it used itself. In the eight libraries for AArch64, x86-64 and ARM 200
  template functions whose C++ name says `void` do, before 270.

Regressions: `number_registers` has three sets of 2,560 random functions that hand numbers to each other, for eight
targets at four levels, and compares the place, the width and the value of each. `argument_lists` has functions with and
without a list of arguments, `unknown_results` functions that use what an unknown function returns. `call_signatures`,
`expression_reduction`, `function_results`, `call_arguments`, `floating_atomic_semantics`.

**BLK-86 is fixed in the development tree.** Some processors have a fault that the linker works around: it moves an
instruction out of its function, or leads a jump another way, and gives the new piece a name like that of a function.
Mint knows these names now and reads the piece as a part of the function that jumps there. The rule is in the ABI
contract, in [jumps inside a function](abi-binding-contract.md#jumps-inside-a-function).

- **In the libraries.** Of the 14 sample libraries only the OpenMP runtime for AArch64 has such pieces, two of them.
  `KMPAffinity::pick_api` ended at its piece, and `__kmpc_atomic_fixed2_neqv` had 123 of its 163 lines. Both are
  complete now. One other text changed: `__kmp_env_initialize` calls `pick_api` and shows it without a result.
- **Names from 0.9.** 0.9 ended the function at the jump. The names that it gave to the variables of such a function
  are still found.
- **Limits.** The names are those of `lld` and, for the Cortex-A53, of GNU `ld`. The latter come from its sources: no
  file that it linked was tried. A piece that is called is a function of one jump and keeps its name.

Regressions: `moved_code` links the same source with and without these pieces, for AArch64 and Thumb, and compares the
texts, also under the names of GNU `ld` and without symbols. `release09_names` has a project with a moved load.

**BLK-87 and BLK-88 are fixed in the development tree.** Both are about registers that hold nothing for the reader. The
rules are in the ABI contract, in [calls](abi-binding-contract.md#calls-to-a-function-without-a-declaration) and
[results](abi-binding-contract.md#result-of-a-function-without-a-declaration).

- **Random functions.** 48 sets with 122,880 functions show no such argument or result any more. 12 of these sets had 72
  before. BLK-88 was found in the other 36, in 2 of 92,160 functions.
- **In the libraries.** Of the 14 sample libraries three change: 47 functions, 90 lines less, almost all of them
  `void` functions that a call showed with a result. Compared with the debug information of 3,361 functions of Lua and
  googletest, no header got worse.
- **Limits.** 29 of 41,266 calls still show another result type than the header of their function, 39 before.

Regressions: `call_signatures` has the cases one by one, `unknown_results` compares the calls of a function with its
header.

**BLK-89 is fixed in the development tree.** Code can rely on the registers that a function of the same file leaves
alone. The rules are in the [ABI contract](abi-binding-contract.md#result-of-a-function-without-a-declaration), under
"Registers that a call leaves alone".

- **How it was found.** GCC works like that at `-O2` on its own
  ([`-fipa-ra`](https://gcc.gnu.org/onlinedocs/gcc-15.1.0/gcc/Optimize-Options.html)). No GCC was at hand, so three tests
  now compile their sources with the same option of clang, `-mllvm -enable-ipra`.
- **Measured.** Before, `call_arguments` found 406 problems in 24 such images, `function_results` 55 in 36 and
  `number_registers` 42 in 9. Now there is none, and the recovered functions return what the original ones return.
- **In the libraries.** The NDK does not use the option. Of the 14 sample libraries four change, 7 functions in all, and
  no header among them. In Lua for ARM and Thumb a division by zero now returns `0x0`, no longer the result of a function
  that does nothing. 25 of 41,266 calls show another result type than the header of their function, 29 before.
- **Names from 0.9.** 0.9 had a variable for what a call left in such a register. Now this is the value from before the
  call, and a name for the old variable is kept in the project but not shown. Of 1,105,159 variables in eight builds this
  concerns 3.
- **Limits.** They are in the contract: calls of unknown functions, and numbers in `q0` to `q3` of 32-bit ARM. For 32-bit
  x86 clang cannot use the option, and no file that GCC compiled was tried. The option of clang is an experiment. In one
  random program for RISC-V the compiled code counts on a register that a function behind a tail call overwrites. The
  text shows `op_undefined()` there, which is what the machine code does.

Regressions: `call_arguments_kept`, `function_results_kept`, `number_registers_kept`, and the single cases in
`call_signatures`.

**BLK-90 is fixed in the development tree.** 0.9 had no empty block in front of a function. Mint rebuilds that form to
find old names (BLK-17), but its last step refused a function that begins with a loop, because a jump leads to the first
block then. The names in such a function stayed in the project and were not shown.

This concerns small functions, such as one that waits for a flag. For most of the others 0.9 reported `cannot recover types
from invalid SSA`, so they have no names: of 220 functions that begin with a loop in eight builds of Lua and googletest it
showed two. Two new projects of 0.9 hold 47 and 130 names in such functions. 47 and 127 of them are carried over, before 9
and 24.

Regressions: `release09_names`, `release09_forms`.

**BLK-91 is fixed in the development tree.** The pseudo-C writes a value that is read once inside the expression that reads
it. There was no limit to that, so a long computation without a branch, such as an unrolled checksum, became one
expression. 0.9 did not have this defect: it gave the result of every instruction a variable.

- **The stack.** Every operation inside another one needs stack. With 1 MB of it, which is what a thread of the app has,
  the process ended from 400 to 1,200 operations on, depending on their kind.
- **The time.** The text of an operand that is read as a signed number was made twice, and so was everything inside it. 22
  shifts one after another took 4 s, each further one doubled the time, and 50 did not end within 100 s.
- **Now.** A value gets a variable of its own before more than 32 operations are inside each other, and each operand is
  written once. What one machine instruction does stays together. Chains of 20,000 operations of 17 kinds are shown.

Regressions: `expression_depth` writes such chains on a thread with that much stack. `semantic_differential` compiles three
functions of 48 steps again and compares them with their source.

**BLK-92 is fixed in the development tree.** It was found while other long inputs were tried after BLK-91. Several steps
looked at the whole function again for each call, condition, `return` or stored value in it, or at all functions for each of
them. Their time and memory grew with the square of the length. The step for the list of functions was like that in 0.9, too.

| Input, one run of `mint_headless` on a Mac | 0.9 | Before | Now |
| --- | ---: | ---: | ---: |
| Opening a library with 40,000 small functions | 6.2 s | 5.9 s | 0.6 s |
| AArch64, one function with 5,000 calls | 0.3 s | 3.7 s | 0.1 s |
| AArch64, one function with 5,000 conditions | 3.8 s | 5.4 s | 0.6 s |
| 32-bit x86, one function with 4,000 calls | gives up | 4.9 s | 0.4 s |
| 32-bit x86, one function with 6,000 calls through pointers | gives up | 12.9 s, 1.0 GB | 1.8 s, 0.4 GB |

Two limits for very long functions remain. From about 1,500 loops, 3,000 `return`s or 4,000 conditions on, the text has
labels and `goto` in place of the structure and the status `budget-exhausted`. From about 2,000 calls through pointers on,
32-bit x86 code says that nothing shows how many bytes such a call takes off the stack.

Regressions: `long_functions` compares the processor time for one length and for four times that length, for nine kinds
of input. `ssa_opaque_join` compares the dominators of 3,000 small graphs with their definition. On a
[tablet](../../quality/performance/sm-t720.md) the library with 40,000 functions opens in 3.8 s, and in 49 s with 0.9.

**BLK-93 is fixed in the development tree, and so are BLK-94 and BLK-95, which were found on the way.** For the text of a
function Mint asks what the functions that it calls do: which arguments they read, which memory they write, what they return
and which fields they use. It asked all of that again for each text. Now the answers stay until the code, a declaration or a
type changes. A name or a comment changes none of them.

| Pseudo-C on a [tablet](../../quality/performance/sm-t720.md), in ms | 0.9 | Before | Now |
| --- | ---: | ---: | ---: |
| Lua for AArch64, the first function after opening | 50 | 326 | 244 |
| Lua for AArch64, each of 50 further functions on average | 66 | 226 | 105 |
| Lua for AArch64, the first function again after a comment | 48 | 322 | 48 |
| GoogleTest for x86-64, the first function after opening | 368 | 973 | 683 |
| GoogleTest for x86-64, each of 50 further functions on average | 42 | 81 | 37 |
| GoogleTest for x86-64, the first function again after a comment | 362 | 981 | 401 |

- **The same text.** An answer counts only when everything that it rests on is the same again. The bounds of a search end it
  in the same place as before. The texts of all 21,461 functions of 15 libraries are the same as without the change, in three
  different orders.
- **What remains.** The first function still takes longer than in 0.9, which did not look into the called functions this far.
  In Lua for AArch64 0.9 has no pseudo-C for 7 of the 51 functions.
- **Memory.** All that is kept has bounds. After 51 texts of Lua the app needs 173 MiB in place of 134 MiB on the tablet for
  AArch64, and 154 MiB in place of 142 MiB for x86-64. For GoogleTest and the C++ library it needs as much as before.
- **BLK-94.** The text says that the search did not finish, and no longer names a contradiction.
- **BLK-95.** A patch of a function that only jumps to an import gives it the name of the new import.

Regressions: `callee_cache` compares random programs with and without kept answers, field by field and at the bounds.
`invalidation` and `memory_dependencies` check which edits forget and which ones keep. `memory_effect_oracle` and
`layout_propagation_oracle` ask everything again with kept answers. The rules are in the
[memory contract](memory-summary-contract.md#dependencies-and-reuse-mem-05). BLK-96 was found on the way.

**BLK-96 is fixed in the development tree.** A function can end with a jump to another one. That one finds its arguments
where the caller of the first has put them, in registers and on the stack. Mint followed the registers, but not the stack.

| Source | Shown for | Before, without the cast | Now |
| --- | --- | --- | --- |
| `removes3(a, 41, a + 5)`, which jumps to an import that takes its arguments off the stack | 32-bit Windows | `_removes3_12()` | `_removes3_12(a_stack0, 0x29, v4)` |
| `jumps3(a, 21, a + 5)`, which jumps to an import that does not | 32-bit Windows | `jumps3()` | `jumps3()`, and the text says that there can be more |
| The header of `jumps12`, which jumps to a function of the same file with 12 parameters | 32-bit Windows | `(void)` | 12 parameters |
| The same | x64 Windows, x86-64 Linux | 4 and 6 parameters | 12 parameters |

- **On x86-64, too.** The entry named only 32-bit Windows. Where arguments lie behind the last register, the recovered code
  of a caller computed another number than the program: it called a function with ten parameters and passed six.
- **Functions of other libraries.** When nobody knows the function behind the jump, the header and the calls say that there
  can be more. The pieces that the linker puts in front of imports on Linux say so as well. Their header was `(void)`.
- **In the libraries.** 1,588 of the 21,461 texts of 15 libraries change, and 893 of them only get that remark. 78 calls show
  more arguments and 8 headers more parameters; none shows fewer. When the text shows the value of every argument on the
  stack, it no longer computes the stack pointer for the call. All in all the texts are 6,018 lines shorter.
- **Random functions.** In 1,100 images for ten targets 1,091 of 27,653 headers and 2,352 of 55,580 calls were incomplete or
  wrong. 13 headers and 4 calls are left, and all of them are BLK-97.
- **Limits.** Mint follows a jump through at most 64 functions and counts at most 32 words on the stack. Behind that, the
  text says that there can be more. It says so, too, where a ninth `float` or `double` lies on the stack while registers for
  integers are free.

Regressions: `jump_arguments` compares 44 functions with their source, for ten targets at four levels. `call_arguments` runs
the recovered callers. `call_signatures` has the single cases. BLK-97 and BLK-98 were found on the way.

**BLK-97 and BLK-98 are fixed in the development tree.** Both left a parameter out of a header, so the calls of that function
missed it, too.

| Source | Shown for | Before | Now |
| --- | --- | --- | --- |
| `u32 c = a + b; return chosen & 4 ? take1(c) : kept(c);` | x86-64 | `sum_ways(void)`, and the text adds `in_rdi` and `in_rsi` | `sum_ways(uint64_t a_rdi, uint64_t a_rsi)` |
| `__atomic_fetch_add(at, value, __ATOMIC_SEQ_CST);`, and nobody uses the result | x86-64 | `add_value(void)` with the status `complete` | `add_value(uint64_t a_rdi, uint64_t a_rsi)` |

- **A value for several calls.** When nothing but calls can read what is in an argument register, one of them does, because a
  compiler does not compute what nobody uses. So the function reads the parameters that the value comes from, also when no
  single call proves it. When all these calls are known and none of them takes the register, nothing is added.
- **Atomic instructions.** They read their address and their values, whether or not anything reads what they return.
- **In the libraries.** 28 of the 21,461 texts of 15 libraries change, and none of them loses anything: `luaK_fixline` in both
  builds of Lua for x86-64, 13 functions of the OpenMP runtime for AArch64, ten of it for x86-64 and three of `libc++`.
- **Random functions.** 1,100 images for ten targets had 30 incomplete or wrong headers and calls, and have 9 now. All
  of these are in one image for Windows on ARM64, where a ninth `float` lies on the stack. The text says there that an
  argument can be missing.
- **Limits.** The atomic instructions of 32-bit ARM, `ldrex` and `strex`, have no model, and neither have `lr` and `sc` of
  RISC-V. A text with one of them says so.

Regressions: `call_arguments` compares ten more functions with their source for nine targets and runs them on AArch64 and
x86-64. `call_signatures` has the single cases.

**BLK-99 is fixed in the development tree.** A compiler makes a jump of the last call of a function. When Mint did not know
the target, the text ended there. Now it shows the call through the pointer and hands its result on.

| Source | Before | Now, without the casts |
| --- | --- | --- |
| `return o->table->put(o, value + 3, 2200);` | `Unresolved indirect transfer`, the target and `__builtin_trap()`. `value` is no parameter | `vf_rax = call(v3_2, a_rdi, (uint32_t)a_rsi + 0x3, 0x898); return vf_rax;` |
| `case 3: return f(a + 12, 3100);` in a `switch` with a test | The same, and the `switch` is `not a proven list` | The call, and the `switch` has `proven table indices` |
| The stub that a library without `-Bsymbolic` has for its own function `plus` | The same | `v0_rax = plus(a_rdi, a_rsi); return v0_rax;`, and that another library can replace `plus` |

- **When it is a call.** The stack pointer is where it was at the entry, and the target comes on every way from a place where
  programs keep the address of a function: a register or a stack word that the caller has filled, the result of a call, a
  word behind a pointer, a variable, or a table with an index. What the file says about such words must not contradict: a
  variable or a table that holds a place inside of a function is no source of calls.
- **When it is none.** A computed target, the return address, and a jump in a function that takes the address of one of its
  own labels stay `Unresolved indirect transfer`. So does a table whose address the code names and that holds only zeros in
  the file, such as an array of callbacks that the program fills later.
- **Several known targets.** A choice between functions is a call, too, and no longer an unresolved jump or a `switch`.
- **In the libraries.** 3,981 of the 21,461 texts change. 2,664 of them had an unresolved transfer and have none now; 1,629 of
  these are stubs of the library's own functions. No text has a new one. Lua, GoogleTest, the OpenMP runtime and `libc++`
  for AArch64 and x86-64 had 837 such functions without the stubs and have 18: 14 with labels, two with a table that nothing
  limits, and `__libunwind_Registers_x86_64_jumpto` in two files. 19 functions of the OpenMP runtime that showed a word as
  their result, such as `__kmpc_flush`, are `void` now, as in the source. More functions are complete, so Mint follows more
  evidence about structures. Opening Lua for AArch64 and writing 60 texts takes 25% more instructions than before, for x86-64
  10%, and in the four other large files 1% to 4%.
- **Random functions.** 1,600 images for ten targets have 22,400 functions that end with such a call, each with a twin that has
  the call in its middle. Apart from BLK-100 no call has a wrong argument or misses one without saying so.
- **Limits.** The text still says `Indirect call target unproven`, because Mint does not know who is called. A value that
  something else reads as well, for example the object of a method, can be left out, and the text says that the call can have
  more arguments. `return handler ? handler(v) : v;` shows `void` on AArch64, ARM and RISC-V, because it is the same code as
  `if (handler) handler(v);`. An ordinary call in its place had this limit before. A Windows file without symbols does not say
  where its smallest functions start. There, a table of them can be shown as a `switch` with these functions as its cases. A
  function is no longer proven to never return when its last jump chooses between several functions that never do.

Regressions: `pointer_exits` compiles 26 functions for ten targets at four levels, compares each call with the source, opens
the project again and compares two versions of the file. `call_arguments` has five more such functions. `function_results`
checks the result of one that calls on one of its ways only. `indirect_flow` has the single cases. `x86_pic_switch`,
`arm64_guarded_switch`, `computed_transfers`, `switch_matrix` and `headless_script` check what stays a jump.

**BLK-100 to BLK-102 are fixed in the development tree.** All three were reproduced on the revision that fixed BLK-99.

- **BLK-100.** On ARM and Thumb an unknown call can use `r1` and pass two words in `r2` and `r3`, or pass one
  aligned 64-bit argument there. Clang at `-O2` produces identical instructions for `target_is_word` and `wide_pair`.
  The ABI report and the comment at the call now give both readings. The call remains partial. A declaration
  selects the right list and removes the warning. `call_signatures`, `call_arguments` and `call_arguments_kept`
  cover untouched and shared values, a tail call, stripped files and a change of declaration followed by reopen.
  In two builds of the bundled Lua 5.5.1 (NDK r28c, ARM and Thumb, `-O2 -Bsymbolic`) the only changes across
  1,324 function texts were the new diagnostics in `dumpFunction` and `luaM_growaux_` in each build.
- **BLK-101.** Before the fix, 11 of the 12 moved stubs for AArch64, RV32 and RV64 in `pointer_exits` counted as
  changed. Now four stubs on each of seven ELF targets match. Mint checks the current instructions and the binding
  of the slot before ignoring the address operands. A different import, a changed address calculation in ordinary
  code and a stub whose instructions disagree with its slot still count as changes. `loader_depth` also checks
  edits to the slot and the required library and symbol version.
- **BLK-102.** For Windows x64, `in_middle` now shows `call(a_rcx, (uint32_t)a_rdx, 0x708)` without the function
  cast, then adds one to the result. The dispatch slot can be read directly or through a register. The address
  initially stored there supplies no evidence of the callback. `guard_dispatch` builds 16 DLLs at four optimization
  levels and checks ordinary calls, tail calls, two callbacks in succession, a pointer read from an object, a
  check-only slot, argument edits and project reopen. The [ABI contract](abi-binding-contract.md#transfers-that-leave-a-function)
  describes how Mint identifies the slot.

**BLK-42 is fixed in the development tree.** A breakpoint with a readable continuation shows
`op_breakpoint()` and the code that runs if the debugger resumes without edits. The status is `partial`.
The [flow rules](abi-binding-contract.md#transfers-that-leave-a-function) keep a terminal trap, undecodable
bytes or a neighbouring function from becoming a continuation. In `no_return`, `broken` used to lose its second
store and return. The test now checks the whole body in stripped ELF and PE images, restores saved analysis,
and checks raw bytes and function boundaries separately.

**BLK-103 is fixed.** [The list](../../gradle/verification-metadata.xml) has the 24 files, and nothing else in it changed. Each file was
compared with the checksum that Google Maven or Maven Central publishes: SHA-256 for 18 of them, SHA-1 for the 6 older ones that
have no other. [The procedure](dependency-inventory.md#updating-a-dependency) names the release tasks now.

**BLK-104 is fixed.** The script names the class too, and the archive check passes on the release candidate. Of BLK-105, `ledger`
passes in a fresh clone now, and `fuzz` takes the library that the runner names. The rest of it is open.

## Reproduced findings

| ID | Priority and scope | Observed result and reproduction | Closure condition |
| --- | --- | --- | --- |
| BLK-01 | P1 · Batch and headless, AUTO-01 / CORE-01 | Run `mint_headless app/src/main/assets/libmintdemo.so decompile 0xffffffffffffffff`. Output reports `Decompilation status: error` and `not-found`, with process exit 0. Send the same input and address to `tools/mint_batch.py --command decompile --address 0xffffffffffffffff` using that headless executable. The report records `status: ok` and `exit_code: 0`. Downstream jobs can accept a missing result as successful. | Provide a stable outcome contract, distinguish process success from analysis outcome, and verify that missing functions cannot produce successful batch results. Keep legitimate partial output available and explicitly labelled. |
| BLK-02 | P1 · Host validation, QA-01 / QA-10 | The ASan/UBSan `mint_probe` on AArch64 NDK r28c `libc++_shared.so` reports index 7 out of bounds for `size_t[6]` in [probe_main.cpp](../../app/hosttest/probe_main.cpp#L159). Reproduced with `UBSAN_OPTIONS=halt_on_error=1`. The failure is in the host report's origin tally. | Use a tally that covers every `FunctionOrigin`, add regression coverage for origins beyond the original six and rerun the sanitized real-binary probe. Keep product memory-safety findings distinct from harness failures. |
| BLK-03 | P1 · JNI validation, QA-08 / QA-10 | `PlatformJniProbe` fails on a permitted localhost loopback. Its [mock](../../app/hosttest/jni/PlatformJniProbe.java#L325) expects `qSupported:swbreak+;vContSupported+`. The [client](../../app/src/main/cpp/mint/debug/debugger.cpp#L424) also advertises `multiprocess+`, so the fixture closes the peer. The separate native debugger CTest passes. | Make the fixture validate the current feature negotiation without depending on feature order, and pass the full `run.sh jni` suite with loopback available. |
| BLK-04 | P1 · Reproducible corpus, QA-01 / QA-03 | Stock NDK r28c `llvm-objcopy` fails to generate `aarch64-be-gnu.so` in the [big-endian corpus](../../app/hosttest/big_endian_corpus.cmake) with an invalid `SHN_XINDEX` symbol diagnostic. The full baseline used Homebrew LLVM 23.1.3 for this generated fixture and ran its tests successfully. | Make the default build reproducible from a clean directory with a declared compatible tool or equivalent deterministic fixture recipe. Keep big-endian GNU-compressed debug coverage enabled. |
| BLK-05 | P1 · Release traceability, REL-02 / REL-01 | The distributed 0.6 APK and prepared AAB embed `ac14fbdddbe3d6705170f113c5b8134c93f7351f` in `version-control-info.textproto`, while `0.6-preview^{}` resolves to `d607c10a886c37fc94cc9bf64aeddaec77a6a920`. The baseline rebuilt both locally with the correct revision and compared functional ZIP payload entries byte for byte. Those entries match. This confirms a provenance mismatch in the original artifacts. | Commit before building. Verify embedded revision, clean source state, artifact digest and tag before publication. Reject mismatches in the release pipeline. |
| BLK-06 | P1 · Secondary platform documentation, SCOPE-04 / SCOPE-06 | The [README PE32+ row](../../README.md) groups ARM64 and x86-64 with Windows64 prototype storage. The [ABI model](../../app/src/main/cpp/mint/analysis/abi_model.cpp#L183) selects Windows64 storage only for x86-64. ARM64 PE loading and Windows ARM64 ABI modelling have different support boundaries. | Correct the compatibility claim wherever it is surfaced and explicitly report unsupported Windows ARM64 ABI. Qualify the actual model independently before promoting ARM64 PE to production scope. |
| BLK-07 | P1 · Saved ELF64/x86-64 reopen, PERF-02 / PERF-04 | Reopen the unchanged NDK r28c x86-64 `libc++_shared.so` Program. Mint rejects the derived cache with `cached switch cases need further discovery` and runs full discovery. The updated build's median saved reopen is 12.87 s on Pixel 7a across three runs. | Make repeated reopen meet the latency target while preserving fresh validation of switch targets, function ownership and CFG completeness. Compare reopened and fresh analysis on the same input. |
| BLK-08 | Not confirmed · Build supply chain, SEC-08 | On 2026-12-21 an online `./gradlew :app:assembleDebug :app:assembleDebugAndroidTest` reported missing [verification metadata](../../gradle/verification-metadata.xml) checksums for `guava-parent-33.3.1-jre.pom` and `junit-bom-5.10.2.module`. A fresh `--no-daemon` process then built both APKs with strict verification and unchanged metadata; the same long-running daemon also failed on a deleted `dependencies-accessors` cache entry. The failure is attributed to stale daemon state, not to missing checksums. | Reopen as P1 if a strict `--no-daemon` build on a cold cache reports missing checksums. Never build with lenient verification; regenerate entries only through the procedure in [dependency inventory](dependency-inventory.md). |
| BLK-09 | P2 · Dalvik IR, ISA-01 | `return-void` lifts to a return without an operand, which the IR verifier rejects, so such a method has no verified IR. The DEX listing is unaffected. Found while reading the lifter; not yet covered by a test. | The operation is valid in the IR and a fixture with `return-void` passes verification. |
| BLK-10 | P2 · PE32, ABI-03 | On 32-bit x86 the stack pointer is not corrected behind an import or an indirect call that removes its own arguments, such as a WinAPI function. Stack slots read after the call are then off by the size of the arguments. Direct calls inside one file are correct (`callee_cleanup`). A declared `stdcall32` prototype does not help yet. Reproduced with a DLL that calls a `__stdcall` import with two arguments: the restored register is read from the wrong slot. | A declared `stdcall32` prototype corrects the stack behind such a call. Without one, the pseudo-C says that the stack is not known there. |
| BLK-11 | P1 · Pseudo-C calls, ABI-03 | A call can lose arguments in the pseudo-C when its callee has no declaration. [c_emitter.cpp](../../app/src/main/cpp/mint/decompile/c_emitter.cpp) shows the argument registers only up to the first one without a single value assigned inside the function. A parameter that is still in its register ends the list, and so does a value joined from two paths. Whatever was computed only for such an argument disappears from the text. The corpus file `lua-aarch64-stripped.elf`, `decompile 0x31510` (`math_fmod`): the first `lua_isinteger()` has no arguments instead of two, and `lua_pushinteger()` lost the remainder. In samples, 149 of 261 AArch64 and 120 of 259 x86-64 functions of Lua have a call with fewer arguments than the body of the callee uses; in googletest 11 of 206 and 6 of 203. The calls carry the note `Call signature is unverified`. Revision `c72cd5f` behaves the same. | The argument list follows the inferred signature of the callee and says that it is inferred. Compiled fixtures cover a parameter passed on in its register, a joined value and floating-point arguments, and no shown argument contradicts the source. |
| BLK-12 | P1 · Pseudo-C strings, DECOMP-01 | On AArch64 the pseudo-C can show a string argument as another string plus a distance. A string's address is put together by `adrp` and `add`. When the page starts inside some other string, that one is shown instead. The corpus file `lua-aarch64-stripped.elf`, `decompile 0x31510` (`math_fmod`): the message of `luaL_argerror()` reads `"_shr" + 0xd05` instead of `"zero"`. In samples, 29 of 261 functions of Lua with 52 places and 29 of 206 functions of googletest with 90 places; none on x86-64. The number is right, only the text misleads. | A sum of two constants is shown as the one address it is, with the string that starts there. A compiled fixture covers a page that starts inside another string. |
| BLK-13 | P2 · x86-32 memory model, MEM-04 / ISA-02 | On 32-bit x86 a callee may remove its own arguments from the stack. When nothing is known about a callee, the memory model refuses it together with everything that calls it, and the analysis without a calling convention is used. In a sample of Lua built by NDK r28c clang (`-O2`, i686, shared library) this happens to 281 of 332 functions with a body. It starts at 210 callees: 144 import stubs of the form `jmp [ebx+N]`, whose names Mint does not find, and 66 functions that stay incomplete. The second cause is smaller. `fld` and `fstp` are lifted to intrinsics that count as writing every register, so a function with a floating-point argument or result looks as if it did not keep the registers of its caller (4 of 37 functions in [compiled_layouts.c](../../app/hosttest/fixtures/compiled_layouts.c)). The output stays correct, but much less is known. | Import stubs of position-independent code have their names. A callee without a body stays in the model where the balance of the stack proves that it removes nothing. x87 loads and stores have their real effects. The number of refused functions is measured again. |
| BLK-14 | P2 · ARM and Thumb discovery, CFG-03 / CFG-05 | Lua built by NDK r28c clang (`-O2`, ARMv7). (1) A call that never returns can be followed by constants. Functions such as `luaG_errormsg` are read on into them and stay incomplete: 25 were counted first, 78 since the fix of BLK-25 finds more functions. It is not proven that they never return either, so their callers are read on into their own constants. Calls of such functions lose arguments: in eight ARM and Thumb builds 377 of 28819 calls show fewer than they have, and 120 in a trial that ignored the unreadable bytes in this proof. (2) 8 ARM tables of the form `add pc, rN, rM` and 8 Thumb `tbb`/`tbh` tables are not resolved. A function that stays incomplete has no body for its callers, so a call to it can reach everything and shows no layouts. | Code behind a proven call without return is not followed when functions are found again. Both table forms are resolved in a compiled fixture for ARM and Thumb. |
| BLK-15 | P2 · ARM and Thumb strings, DECOMP-01 | Position-independent ARM code keeps the distance to a string in a word behind the function and adds the program counter to it. The pseudo-C shows the load and the sum, so the string stays hidden. Lua built by NDK r28c clang (`-O2 -fPIC`, ARMv7, stripped): in `decompile 0xbf50` (`luaL_checkstack`) the message of `luaL_error()` is `0xbf9c + v3c_2` with `v3c_2 = *(uint32_t*)0xbfa0`. In the whole library 4 lines show a string, on AArch64 705 do. The values are right. | A word at a constant address in memory that the program cannot write is shown as its value, and the sum as the string that starts there. A compiled fixture covers ARM and Thumb. |
| BLK-16 | P1 · Pseudo-C function headers, ABI-03 / DECOMP-01 | The header of a function comes from another analysis than the calls that reach it, and the two can disagree. Headers list vector registers that are only moved or saved. They leave out stack parameters, so every function on 32-bit x86 is shown with `(void)`, and floating-point parameters on hard-float ARM. Results are right since BLK-20 was fixed, but the cast of a call still names a word when the callee returns nothing. In stripped Lua, headers and calls name a different number of parameters for 42 of 468 called functions on AArch64, 50 of 343 on ARM and 457 of 461 on 32-bit x86; in googletest for 78 of 396 on AArch64 and 122 of 395 on x86-64. The calls are the better source: they were compared with debug data. | The header is written from the same signature as the calls. A compiled fixture compares both with the source on every supported convention. |
| BLK-17 | P1 · Names of local variables saved by 0.9, STATE-04 | 0.9 stored the name and type of a local variable with a fingerprint of its function. Better control flow and calling conventions changed that fingerprint for many functions. Their saved names stay in the project and are listed as stale, but the pseudo-C does not use them. Lua with every function named in 0.9: 149 of 765 functions on AArch64 and 319 of 771 on x86-64 still match. Projects saved since then use identities that do not depend on the rest of the function. | Names saved by 0.9 are applied where the variable can be found again, and the others are reported when the project is opened. A project written by the 0.9 release covers it. |
| BLK-19 | P2 · Second result register, ABI-03 | Without a declaration only the first register of a call result is followed. On 32-bit targets the upper half of a 64-bit result is shown as `op_undefined()`, with the reason `A register the call may overwrite is read afterwards`. Lua for ARM, `math_fmod`: `v3c_r1 = op_undefined()` after `lua_tointegerx()`. Without optimization such a call can also show one argument too many, as those of `loadInteger` do. | A callee that writes the second result register, and a caller that reads it, give the call a 64-bit result. |
| BLK-20 | P0 · Pseudo-C results, ABI-03 / DECOMP-01 | A function with a result can be shown as `void` with a plain `return;`, and the status can still be `complete`. There are two causes. (1) The function returns one of its arguments unchanged. [c_emitter.cpp](../../app/src/main/cpp/mint/decompile/c_emitter.cpp#L863) reads every value that came from the caller as "no result was set", also when the function itself moved it into the result register. `long long* f(long long* p) { p[3] = 7; return p; }`, clang `-O2`, is enough. `operator<<` that returns its object and constructors built by MSVC look like this. (2) On x86-64 the function passes on the result of its last call and does nothing else with `rax`, as in `return work(p, 1);`. The SSA form then records no result. Both were reproduced on x86-64 with ELF and PE32+ files, the first one on AArch64 too. `prototypes` lists the result of the first kind, so the text contradicts Mint's own analysis. Compared with debug data, `void` is wrong for 35 of 218 functions of googletest with an integer or pointer result on x86-64, for 34 of 217 on AArch64, and for 6 of 438 functions of Lua on x86-64. | A value that the function itself puts into the result register is returned, and so is the result of a last call. The header agrees with `prototypes`. A compiled fixture with known results covers x86-64, AArch64 and PE32+. |
| BLK-21 | P1 · Overlapping instructions, CFG-01 / CFG-05 | The graph of a function can lose an edge when two paths decode the same bytes differently. (1) [cfg.cpp](../../app/src/main/cpp/mint/analysis/cfg.cpp#L153) finds the last instruction of a block by counting in the list of all instructions. An instruction that another path decoded in between shifts the count, so the jump at the end of the block has no edge. The text stops with `Branch leaves the recovered function`. If nothing else reaches the target, the function fails with `value N does not dominate instruction M`. In an obfuscated x64 program 56 of 265 functions fail like that, and all 56 have blocks that no edge reaches. (2) `je 1f; lock; 1: cmpxchg` jumps behind the prefix. The two decodings meet at the next instruction, but no block starts there, so the path with `lock` ends with `Missing continuation after recovered block` and `__builtin_trap()`. The atomic operations of older glibc versions are written this way; no glibc binary was checked. Both were reproduced with small assembly files for x86-64. `cmpxchg` without `lock` has no model yet either. | The last instruction of a block is the one the block itself decoded, and a block starts where two decodings meet. Fixtures cover a jump into an instruction of another function and the jump behind `lock`. |
| BLK-22 | P2 · PE loader, FMT-03 | A PE file is refused with `PE section has invalid virtual/file range` when `SizeOfHeaders` is larger than the file offset of its first section. [pe_image.cpp](../../app/src/main/cpp/mint/loader/pe_image.cpp#L91) requires the raw data of a section to start behind the headers. Only the addresses in memory must not overlap. Reproduced with a small DLL after `SizeOfHeaders` was changed from 0x400 to 0xA00; an x64 program from a user has the same values, and Ghidra opens it. | Such a file opens with a warning and gives the same functions as with the usual value. Sections that overlap in memory are still refused. |
| BLK-23 | P1 · Names of imported functions, FMT-03 / DECOMP-01 | A call that reads its target from the import table has no name in the listing or in the pseudo-C: `v = *(uint64_t*)0x1800020f8;` and then a call of `v`. The loader knows the name of that slot. MSVC programs call imported functions this way, so their system calls stay anonymous and library contracts do not apply. A stub of the form `jmp [slot]` in a PE file is listed as `sub_...`. ELF files built with `-fno-plt` have the same on x86-64 and AArch64, while a call through the PLT is named. In PE32 files such a call has no arguments either. Reproduced with small files of all these kinds. | A call through a slot that only the loader fills has the name of the import and uses its declaration or library contract. The report still says that the loader decides the target. Fixtures cover PE32, PE32+ and ELF with `-fno-plt`. |
| BLK-24 | P2 · x86-64 operand forms, ISA-02 | Some operand forms are lifted to IR that the verifier refuses, and the whole function ends with the status `error`: an address with an index byte that names no register (`[rbx + riz*8]`), a memory operand with a 32-bit address in 64-bit code (prefix `67h`), the same behind a segment (`mov rax, gs:[eax*8 + 0x1480]`, which MinGW libraries use for thread slots), and `fnstenv` / `fldenv`. Reproduced with an assembly file. Apart from the thread slots these forms are rare in compiled code. In the obfuscated program of BLK-21 they stop 33 of 265 functions. | Each form has the right address, or is reported as an instruction without a model, as `fnsave` is now. A fixture covers every form. |
| BLK-25 | P2 · Functions reached only by address, CFG-01 | A function that nobody calls directly is not found when the file has no unwind table for it: a callback, a handler stored in a variable, and in PE files also a table of function pointers. ELF files list such tables as candidates because of their relocations; the base relocations of PE files are not used. 32-bit Windows programs have no unwind table at all, and on x64 leaf functions have no entry. In a small test 4 of 7 functions are missing in PE32 and PE32+, and 2 of 7 in ELF without unwind tables on three architectures. In three foreign programs Mint finds 47 of 73, 101 of 354 and 2 of 10 functions that Ghidra lists; it was not checked that all of them are functions. | A code address that a known function computes or stores, or that a relocation names, becomes a candidate, never a proven function. A fixture counts found, missed and invented functions. |
| BLK-26 | P2 · Pseudo-C strings, DECOMP-01 | A string of 16-bit characters is shown as a number. A small C file with `note("BINARY", v)` and `note(u"BINARY", v)`: the first call shows the text, the second one `0x180002028` in a PE32+ file and `0x340` in ELF files for AArch64 and x86-64. The address is right. Windows programs use such strings for nearly all names of files, windows and registry keys. | An argument that points at 16-bit text which ends with a zero word is shown as `u"..."`. A compiled fixture covers PE32, PE32+ and ELF, and data that only looks like such text. |
| BLK-27 | P2 · Computed `goto`, CFG-03 / CFG-05 | When nothing limits the index of a jump table, as in `goto *targets[*code++]`, the pseudo-C ends at the first such jump with `__builtin_trap()`, `Unresolved indirect transfer` and the status `partial`. The code behind the labels is not shown at all. `luaV_execute`, the interpreter loop of Lua, is such a function. Reproduced with a small C file. | The labels of a table that only this function uses are shown as possible targets, and the report says that the list is not proven. A compiled fixture covers a table with and without a bound. |
| BLK-29 | P2 · Jumps to a variadic function, ABI-03 / ABI-04 | A function that takes variable arguments saves all four argument registers on ARM and Thumb. In a file without symbols a function that ends with a jump to it owns this code too, so it seems to use the four registers itself. `return format(p, "small", v);` at the end of `named(p, v)` is enough: the header of `named` lists `a_r3`, and its callers pass four arguments. AArch64 is right, and so are ARM files with symbols. Results do not change. In nine ARM and Thumb builds of Lua 28 of 32496 calls have such extra arguments, for example those of `luaX_token2str`. | Registers that a variadic function only saves are no arguments of a function that jumps to it. `call_arguments` covers ARM and Thumb without symbols. |
| BLK-30 | P1 · Chains of computed jumps, CFG-03 / CFG-05 | Obfuscated code jumps to addresses that it computes itself, as in `adr x16, 1f; br x16`. Mint follows such a jump, but every further one in the same function takes another pass over the whole program, and after eight passes the search gives up. Then no computed jump of any function is followed, apart from simple jump tables, and functions that only their address leads to are not listed. Reproduced with a small assembly file for AArch64: with seven such jumps in a row every function is `complete`; with eight, that function and an unrelated one with a single jump end at `Unresolved indirect transfer`, although the comment behind it names the right target. In a generated file 52 of 153 obfuscated functions stop at such a jump. One function there has 498 of them, so a higher limit does not solve it: with 200 passes the search is still not finished, and it takes 233 s instead of 10. | A function that does not settle stays open alone, and all others keep their targets. A chain is followed inside its function within a stated budget. A fixture has a chain longer than today's limit next to a function with one jump, a jump table and a callback. |
| BLK-31 | P2 · x86-64 compare and exchange, ISA-02 | `cmpxchg` with a 32-bit operand, with and without `lock`, clears the upper half of `rax` in every case. The Intel manual writes the accumulator only when the values differ, so that half stays when they are equal. Found while reading [lifter_x86.cpp](../../app/src/main/cpp/mint/ir/lifter_x86.cpp); `floating_atomic` expects the cleared half. A small program under Rosetta clears it too, and compiled code does not read it, so only hand-written code can show the difference. | The upper half stays when the values are equal, checked on an x86-64 processor. Code that reads only the lower half is shown as briefly as now. |
| BLK-32 | P2 · Conditions that never change, CFG-03 / CFG-05 | Obfuscated code jumps over bytes that are no code with a condition that always holds, as in `xor ecx, ecx; je 1f`. Mint follows both ways, so it reads those bytes too. The pseudo-C has the right code under `if (0x1)` and `__builtin_trap()` behind it, and the function stays incomplete with `Missing conditional successor` or `Instruction could not be lifted`. Reproduced with small assembly files for x86-64 and AArch64. In a generated x86-64 file 44 of 160 functions are incomplete, and nearly all of them show such a condition. | A way that the instructions right before the branch rule out is not followed, and the report says so. A condition that only arithmetic decides, such as an even `x * (x + 1)`, may stay open. A fixture covers both, and a branch that another way can still take. |
| BLK-33 | P2 · Jump tables over a parameter, CFG-03 | On AArch64 the pseudo-C of a `switch` over a parameter ends at `Unresolved indirect transfer` when the table is read with the register of the parameter itself, as in `cmp w0, #3; b.hi 9f; ldrb w1, [x1, w0, uxtw]`. The caller can leave anything in the upper half of `x0`, so no register holds exactly the index. After a copy, as in `mov w8, w0`, the table is complete, and so is one with an index that the function has computed or loaded. Clang makes such a copy, GCC usually does not. The status is `partial`. Reproduced with a small assembly file; no program built by GCC was checked. | An index that only the table read extends is recognized. A fixture has tables of one and two bytes with the index in a parameter. |
| BLK-35 | P2 · Conditional instructions in a row, ISA-04 / DECOMP-01 | ARM and Thumb code can end a function under a condition, as in `itt eq; ldreq r11, [sp], #4; popeq {r4, r5, r7, pc}`. Each of these instructions is lifted with a condition of its own, so the second one seems to run with two different stack pointers. The way out is then reported as `Branch leaves the recovered function` when it is a jump to another function, and the status is `partial`. For the same reason one conditional `mov` in front of a call can leave the arguments of both calls behind it unclear. In stripped Lua for Thumb 6 functions are affected, for example `luaL_checktype`. Results do not change. | Neighbours with the same condition are one block. A compiled fixture covers a conditional return and a conditional tail call for ARM and Thumb. |
| BLK-36 | P1 · Results of a function that can end in a call that never returns, ABI-03 / DECOMP-01 | The pseudo-C shows `void` for a function that returns a value on one path and ends in such a call on another. Lua for ARM, `luaL_checktype` and 13 others. The status can be `complete`. | The paths that come back decide. A fixture has such a function on every supported convention. |
| BLK-37 | P2 · x86 instructions without a model, ISA-02 | Some common instructions end the pseudo-C with `Instruction semantics are unmodeled`: `leave`, `enter`, `xchg` of two registers, the string instructions with and without `rep`, `clc`, `stc`, `cmc`, `cld`, `std`, `lahf`, `sahf`, `pushf`, `popf`, `rcl`, `rcr`, `loop`, `jecxz`, `bts` on memory, BMI1 and BMI2, `movbe`, `crc32`, `cmpxchg8b`, `cmpxchg16b`, `ldmxcsr`, `stmxcsr` and AVX. GCC ends functions that have a frame pointer with `leave`. Reproduced with small assembly files. The status is `partial`. | The instructions that compilers use have a model, checked against the processor. The rest is listed. |
| BLK-38 | P2 · Remarks above the pseudo-C, DECOMP-01 | The first lines name obfuscation that is not there, as in `OLLVM findings: 3, dispatcher blocks: 0`. An instruction that clears a register, `xor eax, eax`, counts as an opaque predicate and every `switch` as a flattened dispatcher. In stripped Lua for x86-64 422 of 691 functions have such a line, in `libc++` 958 of 2384. | The remark names a place and a shape that is really there, and does not call ordinary code obfuscated. |
| BLK-39 | P2 · Instructions that stop a program, CFG-01 / ISA-02 | Some instructions always stop a program: `udf`, `brk` and `hlt` on AArch64, `udf` on ARM and Thumb, `unimp` on RISC-V, `ud0` and `ud1` on x86. Mint read on behind them or had no model for them, so the bytes behind became code and the status was `partial`. In the 14 measured libraries 10 functions stop at `brk`. | Each of them ends its path on every architecture, and what follows is read only when something else leads there. |
| BLK-40 | P1 · Conditional calls that never return, CFG-05 / DECOMP-01 | On ARM and Thumb a call can stand under a condition, as in `cmp r0, #9; blhi abort`. When the callee never returns, Mint took the whole path for ended. The code behind the call was lost, and the text said `Missing conditional successor`. Found while fixing BLK-14, with a small C file. | The path without the call goes on. `no_return` has such calls in both instruction sets. |
| BLK-41 | P2 · Conditions of an `it` instruction, CFG-01 / ISA-04 | The decoder kept the conditions of a Thumb `it` for the next instruction that it read, also when that one was in another place. An `it` at the end of one piece of code could so put a condition on the first instruction of the next piece. | The conditions hold only for the instructions that follow directly. |
| BLK-42 | P3 · Code behind a break point, CFG-01 | Mint does not read on behind `int3`, `bkpt`, `brk #0xf000` and `ebreak`, except behind a call. With a debugger a program can go on there. A function with such an instruction ends there in the text. Seen while fixing BLK-39; no program that needs it was found. | Code behind a break point is read when it decodes to the end of the function, and is marked. |
| BLK-43 | P1 · `switch` of GCC on ARM, CFG-02 / CFG-03 | GCC writes a `switch` in ARM code as `cmp r0, #4; addls pc, pc, r0, lsl #2` in front of a row of branches, or as `ldrls pc, [pc, r0, lsl #2]` in front of a table. The jump itself is the test. Mint did not follow it, so the cases were missing and the function was incomplete. Reproduced with assembly files that have the same form; no program built by GCC was checked. | Both forms are a `switch` with proven cases and their default. Written and random code runs in the interpreter with the same result. |
| BLK-44 | P2 · Tables of distances in read-only data without a limit, CFG-02 / CFG-03 | A `switch` whose default cannot happen, as in the `match` of Rust or with `__builtin_unreachable()`, has no comparison in front of its table. Right behind the jump Mint reads such a table since BLK-14. In read-only data it does not, because nothing says where the table ends. This is the form of x86-64, position-independent x86-32, RISC-V, Windows x64 and larger tables on AArch64. In Lua for x86-64 5 functions stop there. The text says `Unresolved indirect transfer`. | The table ends where the code names the next one. Its cases are shown and marked as a list that is not proven. `open_tables` covers these architectures. |
| BLK-45 | P3 · Candidates from corrected words, CFG-01 | In an ELF file every word that the loader corrects and that points into code becomes a function at once. An address behind the last instruction of a code section, or of constants in it, gives a function that is none. It is marked as a candidate. | Such an address passes the same tests as one that code names, unless something calls it. |
| BLK-46 | P2 · ARM unwind table, CFG-01 / FMT-02 | `.ARM.exidx` names the start of most functions of an ARM library, also in a stripped one. Mint does not read it, so functions that only their address leads to are candidates or are missing. | Each entry gives a function start, and an entry that ends a range gives none. A stripped fixture has a function that only this table names. |
| BLK-47 | P2 · Floating-point arguments of static functions on ARM, ABI-03 | In a library with the soft-float convention clang still passes `float` and `double` in `d0` to `d7` when the callee is static. Mint applies the convention of the file, so these arguments are missing in the header and at the calls. Both say that there can be more. In eight ARM and Thumb builds of Lua 24 of 32,470 calls are affected. | The convention is chosen for each function whose body reads these registers from its caller. |
| BLK-48 | P3 · Unnamed arguments on 32-bit ARM, ABI-03 | `printf("%d %d %d", b, a, c)` with `b` left in `r1` by the caller of the function is shown without `b`, and the other two can be joined to one 64-bit value. `printf("%llu", c)` with `c` untouched in `r2` and `r3` is shown without it. The text says that a call can have more arguments. | The literal format gives the sizes, and the arguments follow them. |
| BLK-49 | P3 · Leaf functions of PE files, CFG-01 | On Windows a function without a frame has no unwind entry. If only a table of pointers names it and another function ends with a jump to it, its code is shown as a part of that function. Seen in `leaving_jumps` for x64 and ARM64. | A pointer in data that no jump of the function uses makes it a function of its own. |
| BLK-50 | P2 · Functions that run on into the next one, CFG-05 / DECOMP-01 | Hand-written code can end without a jump, right in front of another function. The text ended with `Missing continuation after recovered block` and `__builtin_trap()`. | When the frame is gone, the text calls the next function and returns. Behind a call, or with the frame still there, the remark stays. |
| BLK-51 | P2 · Conditional `ldm` with `pc`, ISA-04 | `ldmne pc, {…}` in data that is read as ARM code gave an operation that the verifier refuses. The function had the status `error` instead of a text with a gap. Found with functions of random words. | The instruction is a jump only when `pc` is in its list. Random words give no refused function. |
| BLK-52 | P2 · Functions behind the own linkage table, CFG-05 | A library often calls its own functions through its linkage table. When such a function never returns, or when the callee is `__libc_init`, the call did not end the path. In `libc++` for AArch64 22 functions ended with `Missing continuation after recovered block`, for example `mutex::lock`. | The path ends when a caller shows that nothing comes back. `no_return` calls through the table on seven targets. |
| BLK-53 | P3 · Pseudo-C strings, DECOMP-01 | In a library that starts at address zero a small number can also be an address in the table of names that the loader reads. Such a number was shown as a piece of a name: in a small test file `"ds_00"` instead of `0x3a0`. Found while fixing BLK-13. | Names that only the loader reads are never shown as strings, also in a file without section headers. |
| BLK-54 | P1 · Large and variable frames on 32-bit Windows, ABI-03 | On 32-bit Windows a function with a frame of more than 4 KiB, and one that uses `alloca`, calls a helper that lowers its stack pointer: `__chkstk` or `_alloca_probe`. Mint did not know that, so every stack slot behind the call was off, and the parameters were read from wrong places. Found while fixing BLK-10, with a small C file. | The recovered functions give the same results as their source, with helpers that the file names and with those that it does not name. |
| BLK-55 | P2 · Stack arguments on 32-bit x86, DECOMP-01 | An argument on the stack is shown as a read of the stack, `*(uint32_t*)((uintptr_t)v2_3 + 0)`, not as the value that was written there. The value is right. A string argument appears only in the line that stores it, and a format of `printf` does not show how many arguments follow. | The call shows the value itself when one store in front of it wrote the whole word. |
| BLK-56 | P2 · AArch64 multiplications, ISA-02 | `umsubl`, `smsubl`, `umnegl` and `smnegl` had no model, so the pseudo-C stopped with `Instruction semantics are unmodeled`. Clang writes them for `x - (uint64_t)a * b` with 32-bit factors. Found in a comparison with another decompiler. | Functions with them give the same results as their source. |
| BLK-57 | P2 · Status of a function with an unproven call, CFG-05 / DECOMP-01 | When the search for the targets of indirect calls ran out of its budget, the whole function got the status `budget-exhausted`, and the command line tool ended with an error. The text itself was complete: only the target of a call was open. Found in the same comparison. | The status is `partial` and names the call. A branch without a proven target still ends the text. |
| BLK-58 | P2 · Arguments of unknown callees, ABI-03 | A parameter that goes on unchanged to a callee nobody knows is not shown as an argument, because no instruction writes it for the call. Clang for AArch64 makes a call with three arguments of `return (*f)(a + 1, b + 1, c) + 1;`, and the pseudo-C shows two. It says `Indirect call signature is unknown`, but not that a register still holds a parameter. Found in the same comparison. | The call shows the argument or says that there can be more. |
| BLK-59 | P2 · Long texts in the pseudo-C, DECOMP-01 | A text of more than 200 characters ended after 200 of them, and nothing said so. Then a call seemed to get another text, and a cut format named too few arguments. Found while fixing BLK-26. | A cut text says how many characters are missing. A format that is cut decides nothing. |
| BLK-60 | P2 · Texts with other letters, DECOMP-01 | A text in UTF-8, such as an error message in Ukrainian, was shown as a number. The list of texts left out those with a line end or a tab, although the pseudo-C showed them. Found while fixing BLK-26. | The pseudo-C and the list show the same texts, checked with letters of two, three and four bytes. |
| BLK-61 | P2 · Texts in comments, DECOMP-01 | The names of an enumeration and the entries of a table of texts stand in a comment. A text with `*/` in it ended that comment, and the rest of the comment became code that does not compile. Found while fixing BLK-26. | A text with `*/` stays inside of the comment. |
| BLK-62 | P2 · Dalvik instructions, ISA-01 | The listing had a row for every 16 bits of the code, and the IR took the second unit of many instructions for one of its own. `if-ltz`, `if-gez`, `if-gtz` and `if-lez` ended no block, `const/16 v17` wrote `v1`, shifts of `int` and the arithmetic of `long` became `xor`, and every method was shown without a result. A method that ends inside of a branch made the lifter read up to four bytes behind the code; AddressSanitizer shows it for `if-eqz` as the last unit. Found while fixing BLK-09. | Every opcode has its length and its operands. The operations give the results of Java. Code that is cut is refused or ends there, checked with 20,000 random methods. |
| BLK-63 | P2 · Names in a file, JNI | The app handed the names of a file to Java as they are. A name can hold any bytes, but Java takes only its own form of UTF-8, and the check of JNI calls that Android runs for a debug build refuses the rest. Found by reading the code while fixing BLK-09 and BLK-26, and then reproduced on a tablet: the app ended with `JNI DETECTED ERROR IN APPLICATION: input is not valid Modified UTF-8`. | Bytes that are no character reach Java as U+FFFD, characters above U+FFFF in the form of Java, and a text from Java comes back as UTF-8. |
| BLK-64 | P2 · Names of local variables saved by 0.9, STATE-04 | A function that holds `pause`, `cmpxchg` without `lock`, `bit` or one of a dozen other instructions was not recognised as the one that 0.9 had named, so the pseudo-C showed none of its saved names. The Log counted them as not found. Found by comparing the form of each instruction with the release. | Every instruction in the fixture has the fingerprint that 0.9 gave it. |
| BLK-65 | P2 · Places of unnamed arguments, ABI-03 | On RISC-V an unnamed `double`, as in `printf("%f", x)`, travels in an integer register, and on Apple's AArch64 every unnamed argument is on the stack. The ABI model looked for both in the registers of named arguments. A `double` that a function hands on through an integer register was shown as a `float` parameter. Found while fixing BLK-48. | Calls with a literal format show their arguments on both platforms, and the recovered functions print the same as their source. |
| BLK-66 | P2 · Constants beside code, FMT-01 / CFG-01 | Mach-O and older ELF linkers put constants into the segment with the code, and so does `lld` with `--no-rosegment`. Mint took all of that segment for code. Its texts were shown as addresses and missing in the list of texts, and constants with a symbol, or with an address that the loader fills in somewhere, became functions: a test file with four functions had up to seven more. Found while fixing BLK-55. | The same source gives the same functions and the same texts whether its constants have a segment of their own or not. |
| BLK-67 | P2 · Library functions behind the linker's code, ABI-03 | Thumb code calls a library function through a small piece of code that the linker adds, such as `__ThumbV7PILongThunk_printf`. The contract of the function was not applied to such a call, so arguments could be missing without a remark. Found while fixing BLK-48. | The call has the contract, in ARM and in Thumb code. |
| BLK-68 | P3 · Texts with a colour, DECOMP-01 | A text with a command to a terminal, as in `"\033[0;3%sm"`, was shown as an address, and a `printf` with it did not name its arguments. Seen in the OpenMP library of the NDK while fixing BLK-48. | The text is shown, in the pseudo-C and in the list. |
| BLK-69 | P2 · Parameters behind a computed argument, ABI-03 | A parameter that a function only uses to compute an argument on the stack was missing in the header and at the calls, and nothing said so. On x86-64 `computed_for_stack(a, b)`, which passes `b * 3` as the tenth argument, was shown with one parameter. Found while fixing BLK-55. | The header names them. The recovered callers give the results of their source. |
| BLK-70 | P2 · First opening of a file, PERF-02 | The first opening of a large file took longer than in 0.9. On a tablet with Android 15 (SM-T720) the AArch64 `libc++_shared.so` of NDK r28c took 24.4 and 25.0 s, and 11.8 and 12.0 s in 0.9. Every pass over the program repeated the work of the one before. Found while measuring BLK-07. | A pass takes over what an earlier one found out while nothing that the answer depends on has changed. The analysis gives the same result as without it. |
| BLK-71 | P2 · Files with ARM and Thumb code, CFG-01 / FMT-02 | A function without a name was read in the mode of the last named function in front of it. ARM code behind Thumb code was shown as Thumb instructions when only the header of the program, a list of initializers or a word of the data names it, although these pointers tell the mode. Found while fixing BLK-46. | Without symbols each function has the same code as with them, in libraries that are linked from ARM and Thumb code. |
| BLK-72 | P3 · Tables in the list of function starts, FMT-04 / CFG-01 | Apple's linker writes the table of a `switch` that stands between two functions into `LC_FUNCTION_STARTS`. Mint showed it as a function, `macho_function_N`, with constants as its code. Found while fixing BLK-44: 8 of 15 functions of a small ARM64 library built with `-O0` were tables. | A table that a jump of the program uses is no function, in a new analysis, in a saved one and after a patch. |
| BLK-73 | P2 · Functions reached only by address, CFG-01 | On x86-64 a function that only its address leads to was missing when it clears a register that belongs to its caller, as `xor r14d, r14d` does: Mint took this for a use of the old value. The same happened when a register is set on one of two ways and used behind the same condition. Found while fixing BLK-45. | Clearing a register is no use. A register counts only when every first way to the place brings the old value. No function that the present tests know as wrong appears. |
| BLK-74 | P2 · Numbers that a static function returns, ABI-03 | On 32-bit x86, and on ARM with the soft-float convention, clang lets a function that only its own file calls return a `float` or a `double` in `xmm0`, `s0` or `d0`. Mint looked where the convention of the file has it. The header said `uint32_t` or `void`, the text had no `return` with a value, and the callers computed with an unknown one. Found while fixing BLK-47. | The header, `return` and the callers show the number of the source. |
| BLK-75 | P2 · Registers that are set with themselves, DECOMP-01 | `xorps xmm0, xmm0` makes a register zero and `pcmpeqd xmm0, xmm0` fills it with ones, whatever it held. Mint took both for a use of the old value. The pseudo-C had `x ^ x` in place of a zero, and behind a call it read a register that the call can have overwritten. Found while fixing BLK-47. | Both show a constant and read nothing. |
| BLK-76 | P2 · Arguments that only go on, ABI-03 | On 32-bit x86 a static function gets its first arguments in `ecx` and `edx`. When it handed one of them on to another function and did nothing else with it, the argument was missing in its header and at its calls, and nothing said so. Found while fixing BLK-47. | The header and every call have the argument. |
| BLK-77 | P2 · `float` parameters on RISC-V, ABI-03 | On RISC-V a `float` lies in the lower half of a register, and each instruction that uses it checks the upper one. Mint counted that as a use of eight bytes and showed the parameter as `double`. Found while fixing BLK-47. | A `float` is shown as `float`. |
| BLK-78 | P2 · Number results on RISC-V, ABI-03 | Code for RISC-V loads a constant for a calculation with `float` or `double` through `a0`. Mint took the constant for the result: the header said `uint64_t`, and the number was gone from the text. Found while fixing BLK-47. | The header and `return` show the number. |
| BLK-79 | P2 · Width of numbers, ABI-03 | A vector or an Android `long double`, both 16 bytes wide, could be shown as `double` or be missing. A `float` that a function only hands on was a `double`. A `double` function with a way back that returns zero had a result of 16 bytes. A call whose number nobody reads returned a word. On ARM code that moves both halves of a number to two integer registers and needs one of them passed the other one as an argument. Found while fixing BLK-47. | Parameters, arguments and results have the width of the source wherever the code tells it. |
| BLK-80 | P2 · Lists of arguments, ABI-03 | A function that keeps its last vector parameters on the stack during a call stores the same registers as one with a list of arguments. On AArch64 and x86-64 its header showed `...` in the place of the parameters. On Windows for x64 the same happened to functions that keep their parameters where the caller has reserved room for them. Functions with a list of arguments for Windows on ARM had eight parameters and no `...`. Found while fixing BLK-79. | `...` stands exactly where the source has it, checked for functions of both kinds. |
| BLK-81 | P2 · Results nobody returned, ABI-03 | A function has to put some values into the result register for its own use, for example the constant that an instruction stores. Mint showed them as the result, also of `void` functions and in place of a number that the function does return. The other way round, `__udivsi3` and `__aeabi_uidivmod` for ARM were `void`. Found while fixing BLK-74. | A value that an instruction of the function needs in that register is only a result when nothing better is known. The helpers for division show theirs. |
| BLK-82 | P2 · What unknown functions return, ABI-03 | Mint took every instruction that names a result register behind a call for a reader of the result, also one that only moves a whole register for the number in its lower half or that replaces a part of it. Calls of `operator delete` and `memcpy` returned a `double` or 16 bytes, while a number that the caller does use could be an unknown value. The text said `A register the call may overwrite is read afterwards` in such places. In RISC-V code every call seemed to change the way numbers are rounded. Found while fixing BLK-79. | The call has the type of what its caller reads. The remark stands only where the code uses bits that the call can have changed. |
| BLK-83 | P2 · Arguments left out without a note, ABI-03 | A static function can hand a `float` or `double` on to a function that nobody knows and not use it itself. Its header then says that there can be more parameters, but at its calls the number was gone without a note, for example the second one of `gives(a * 2.5f, b * 3.5f)` on x86-64. The same note was missing on ARM where a value of eight bytes in `r2` and `r3` leaves `r1` out and `r1` holds something. Found while testing BLK-82. | The number has a line in front of the call, and the call says that it can have more arguments. |
| BLK-84 | P2 · Half of a result, ABI-03 | On 32-bit ARM a `double` or an integer of eight bytes comes back in `r0` and `r1`. Mint showed only the first word where Thumb code loads both and frees the frame with one instruction (`ldrd r0, r1, [sp], #8`), and where the first half goes through another register (`vmov r2, r1, d16` and `mov r0, r2`). The header said `uint32_t`, the other half was gone, and nothing said so. Examples are `lua_tointegerx` of Lua for Thumb and a function that returns the constant 2.75. On AArch64 it happened to `getBaseName()` in `libc++`, which returns a pointer and a length. Found while testing BLK-82. | The header and `return` have both halves. |
| BLK-85 | P3 · Arguments loaded with something else, ABI-03 | One instruction can load the address of a function and its first argument, `ldp x8, x0, [x19]` on AArch64 or `ldrd r6, r0, [r4]` on ARM. The call then said only that it can have more arguments. On ARM two arguments behind the missing one could look like one of eight bytes in `r2` and `r3`. Found while testing BLK-82. | The call shows the argument. |
| BLK-86 | P3 · Patches of the linker, CFG-01 | For a fault of the Cortex-A53 (erratum 843419) `lld` moves one load or store of an AArch64 function to another place, with a jump there and one back. For one of the Cortex-A8 (erratum 657417) it leads a Thumb jump that lies across the end of a page through a jump of its own. In a file with a symbol table such a piece has a name, `__CortexA53843419_…` or `__CortexA8657417_…`, and Mint took it for a function. The real one ended with a call of it or at `__builtin_trap()`. What is behind was missing, and a loop was shown as one pass. Without symbols the text was right. Found while testing BLK-81: two such pieces are in the 14 sample libraries, both in the OpenMP runtime for AArch64. | The text goes on through the piece, as it does without symbols. |
| BLK-87 | P3 · Leftovers of an earlier call, ABI-03 | When a function does not read one of its parameters, clang does not set it at the calls in the same file. What the call in front left in that register then stands in the text as the argument, and the call in front is shown with a result that its function does not have, for example `uint64_t` for a `void` function. A function can also leave a loop counter in the result register on one way back and, on another, what its last call left there. It is then shown with a result that it does not have, and that call with an integer in place of its number. Found by random functions while testing BLK-82: 72 of 32,855 calls, 66 of them on 32-bit ARM. | An argument that nobody has set is unknown, and a call has the result type that the header of its function has. |
| BLK-88 | P3 · Parameters that are only handed on, ABI-03 | On x86-64 compilers clear a register with `xor edi, edi`. Mint counted that as reading the register, although the result is always zero. When a function hands its first parameter on to a function that leaves `edi` alone, and clears the register behind that call, the parameter was missing: the header said `f(void)`, and the call inside showed `in_rdi`. Found by random functions while testing BLK-87: 2 of 92,160. No function of the 14 sample libraries has this. | Clearing a register with itself reads nothing, whichever part of it the instruction names. |
| BLK-89 | P2 · Registers that a call leaves alone, ABI-03 | GCC at `-O2` keeps values in registers that a function of the same file does not write, and clang does so when it is asked to. Mint counted on that only for registers that can hold no argument and no result together. In `x0` and `x1`, `r0` and `r1`, `a0` and `a1` or `rax` and `rdx` such a value was lost: the text read `op_undefined()`, or the call in front got a result that its function does not have. A parameter that stays in its register while another function runs was missing in the header, and so was a result that waits there for the return. Found while fixing BLK-87. | The value, the parameter and the result are shown. |
| BLK-90 | P3 · Names of local variables saved by 0.9, STATE-04 | A function that begins with a loop, for example one that waits for a flag, was not recognised as the one that 0.9 had named, so the pseudo-C showed none of its saved names. The Log counted them as not found. Found while writing samples for the rules that keep the form of 0.9. | The names of such a function are applied as in any other. Projects written by the 0.9 release cover it. |
| BLK-91 | P1 · Long expressions, DECOMP-01 | Development builds after 0.9 wrote a computation of many operations without a branch or a stored value between them as one expression. From 400 operations on the process ended because the stack was used up. With signed shifts or sign extensions the time doubled with every step, so that 50 of them did not end. Found by synthetic functions; no function of the 14 sample libraries has such a computation. | A long computation is written in several statements with the same meaning, on the stack that a thread of the app has. |
| BLK-92 | P2 · Long functions and files with many functions, PERF-02 | The time for a function with thousands of calls, conditions, loops, `return`s or stored values grew with the square of their number, and so did the time to open a file with tens of thousands of functions. 5,000 calls in one AArch64 function took 3.7 s on a Mac and 0.3 s in 0.9. Found while testing BLK-91. | Four times the length takes about four times the work. |
| BLK-93 | P2 · Time for one text, PERF-02 / PERF-03 | The pseudo-C of a function takes longer than in 0.9. On a tablet with Android 15 (SM-T720) the first text of Lua for AArch64 took 0.33 s, and 0.05 s in 0.9. On a Mac 50 further functions took 45 ms each, and 4 ms in 0.9. More than half of that is the question what the called functions do with memory, a fifth their types. Both are asked again for each text, although the program is the same. Found while measuring BLK-92. | What was found out about a called function is kept, within a bound, until the program changes. The text is the same as without that, whatever was opened before. |
| BLK-94 | P3 · Reason for missing fields, TYPE-04 | The search for the fields that other functions see behind a pointer has a bound of work. When it was reached while Mint asked whether one way through a function passes two accesses, the answer counted as "no", and the two accesses as a contradiction. The text left the fields out and named a contradiction as the reason. Found by random programs while testing BLK-93; the texts of the 15 sample libraries are the same with and without the fix. | The text says that the search did not finish. |
| BLK-95 | P3 · Names after a patch, STATE-06 | In a PE file a function that only jumps to an import has the name of that import. When a patch leads it to another import, the old name stayed in the list of functions and in the pseudo-C until the next full analysis: `strlen(p)` for code that calls `free`. 0.9 did not show such names. Found while testing BLK-93. | The function has the name of the new import at once. |
| BLK-96 | P2 · Arguments of imports on 32-bit Windows, ABI-03 | A program that uses an import without `dllimport` calls it through a small function that only jumps to it. On 32-bit x86 such a call shows no arguments when Mint does not know the import: `take3()` for `take3(a, 7, a + 5)`. The text names the code of the small function as the source and does not say that arguments can be missing. A function that ends with a jump to such an import has the same defect: its header says `(void)`. An import that takes its arguments off the stack, as `__stdcall` functions do, shows them when it is called directly, but not behind such a jump. On x86-64 and ARM64 the arguments in registers are shown. Behind the last register x86-64 has the same defect, also when both functions are in one file: a function with 12 parameters that only jumps to another one shows 6 of them on Linux and 4 on Windows. Found while testing BLK-93 with clang and `lld-link`; 0.9 shows no arguments on 32-bit x86 either. | What a jump hands on in the stack counts as arguments of the function that jumps, as far as the import shows how many there are. Otherwise the text says that there can be more. |
| BLK-97 | P2 · Parameters behind a computed value, ABI-03 | A function computes a value from its parameters, or only extends or moves one of them, and two calls need it, for example one on each way of an `if`. Each call then takes the value for one that something else reads as well, so neither of them proves the parameter. The header leaves it out, and nothing says so when the called functions are known: `sum_ways(void)` for `int sum_ways(int a, int b) { int c = a + b; if (cell & 4) return one(c); return two(c); }`. The text reads `in_rdi` and `in_rsi` there, and the calls of `sum_ways` show no arguments. This is so on x86-64, 32-bit ARM and RISC-V, and on AArch64 for a value that is only extended or moved. 32-bit x86 loads its parameters from the stack, which counts. 0.9 showed the parameters of this example. Found by random functions while testing BLK-96. | The header and the calls show each parameter that such a value comes from when one of the called functions reads the value. |
| BLK-98 | P2 · Parameters that only an atomic instruction reads, ABI-03 | When the result of an atomic operation has no reader, as in `lock add [rdi + 8], 1`, `xchg [rdi], rsi` or `amoadd.d zero, a1, (a0)`, its address and its value do not count as read. The header says `(void)`, the text reads `in_rdi`, the status can be `complete`, and the calls of the function show no arguments. This is so on x86-64 and RISC-V, and on AArch64 with the instructions of ARMv8.1, such as `ldaddal`. The loops of older AArch64 code are right, and on 32-bit x86 the load from the stack counts. In the 15 sample libraries 11 functions have it: `__shared_count::__add_shared()` and two more of `libc++`, and eight of the OpenMP runtime such as `__kmpc_atomic_fixed4_add`. 0.9 showed these parameters. Found while testing BLK-96. | The header and the calls show each register that an atomic instruction reads. |
| BLK-99 | P2 · Calls through a pointer at the end of a function, ABI-04 | A compiler turns the last call of a function into a jump, also when it calls a virtual method or a callback: `jmpq *0x28(%rax)`, `br x2`. When Mint does not know the target, the pseudo-C ends there with `Unresolved indirect transfer`, the target and `__builtin_trap()`. It shows no call, no arguments and no result, and the status is `partial`. In Lua, GoogleTest, the OpenMP runtime and `libc++` for AArch64 and x86-64 837 of 13,428 functions have such a place, in the OpenMP runtime for AArch64 286 of 1,975. The function does not count as closed then, so a `switch` in it is called `not a proven list` although its index is tested, as in `__kmp_join_barrier`. The stubs through which a library calls its own exported functions end the same way, 775 in these files, although the function has a name. 0.9 does the same. Found while counting why texts are `partial`. | The text shows a call through the pointer with its arguments and hands its result on. A jump that can belong to a table without a limit is still shown as unresolved. |
| BLK-100 | P2 · Arguments on 32-bit ARM, ABI-03 | A call of a function that nobody knows can show `r2` and `r3` as one 64-bit number and leave `r1` out. It happens when `r1` holds a parameter that the function has not touched, or a value that something else reads as well. A 64-bit argument would lie in the same registers, so the registers alone do not decide. `int untouched(four f, int a) { return f(5, a, 1000, 2000) + 1; }` shows `f(0x5, op_abi_unpack_uint64_t(0x3e8, 0x7d0))` without the casts. The text says that the call can have more arguments, but not that the two numbers can be separate ones. 851 of 6,720 random functions with such a call for ARM and Thumb have it. In Lua and `libc++` 33 of 17,916 calls leave `r1` out in this way. In 21 of them all four are separate, for example when Lua calls its allocator. In the other 12 the two registers belong together, and only the object of the method in `r1` is missing. 0.9 ended the list behind `0x5` and said nothing. Found while testing BLK-99. | Two registers are one number when something proves that they belong together. Otherwise the call shows `r1`, `r2` and `r3`, or the text says that both readings are possible. |
| BLK-101 | P3 · Comparison of two versions, DIFF-01 | On AArch64 and RISC-V a stub of the linkage table needs two instructions for the address of its word. When the next version of a file has the stub or the word at another place, the numbers in these instructions differ, and the comparison calls the stub `symbol-only changed candidate`. So the stubs of all imports can count as changed, although they lead to the same functions. On x86 and 32-bit ARM moved stubs are recognized. Reproduced with two versions of a small library. Found while testing BLK-99. | A stub that leads to the same function is the same one on every architecture. |
| BLK-102 | P2 · Calls through a pointer with Control Flow Guard, ABI-04 | A Windows program for x64 that is built with Control Flow Guard puts the pointer into `rax` and calls through a variable of the runtime, `__guard_dispatch_icall_fptr`. The pseudo-C shows a call through this variable, or of the small function whose address it has in the file, with the right arguments. The pointer in `rax` is missing, so nothing says who is called. `int in_middle(pair f, int a) { return f(a, 1800) + 1; }` shows `call(ve, (uint32_t)a_rdx, 0x708)` without the casts, and `ve` is the content of the variable. Reproduced with a small library that clang compiled with `-cfguard`. Found while testing BLK-99. | The text calls the pointer that lies in `rax`. |
| BLK-103 | P1 · Signed release build, SEC-08 / REL-01 | The build of a signed release stops at `lintVitalAnalyzeRelease` with `Dependency verification failed`. Only the release tasks load lint, and [the list of checksums](../../gradle/verification-metadata.xml) came from the debug tasks, so 24 files are not in it. The debug build, the tests and the PR gate do not need them. Found with `tools/mint_release.py` while building 0.10 Preview. | The release tool builds both files with strict verification. |
| BLK-104 | P2 · Archive check of the release level, QA-01 / QA-08 | `app/hosttest/run.sh archive` stops in `javac` with `cannot find symbol: variable ProjectFiles`. `ProjectArchive` uses the class for the project files since they came, and the script names its sources one by one. The PR gate has no such level. Found while checking 0.10 Preview. | The archive check compiles and passes on the release candidate. |
| BLK-105 | P2 · Checks on GitHub, QA-01 / QA-10 | The runs on `master` are red since the push of 0.9 Preview on 22 December 2026. The push run fails in `ledger` and `host-acceptance`, the nightly run of 27 December in `corpus` and `fuzz`; `engine-probe` and `feature` pass there. `ledger` is reproduced: the evidence of SEC-02 named a file in the ignored folder `build`. `fuzz` read its library from a path that exists on macOS only. The reason of `corpus` and `host-acceptance` is not known: the log of the run has only the exit code, and their tests pass on macOS. | A push run and a nightly run on `master` are green. |
| BLK-106 | P3 · Comparison of quality, QA-09 | The test `quality_baseline` passes only in the build folder in which the baseline was measured, `build/fast` of one checkout. The debug information of seven of its samples names the folders of the source and of the build, so their checksum is another one anywhere else: `input aarch64-O2.elf differs from the one measured before`. The results are the same: with the samples of the old folder the engine of 0.10 Preview has 0 differences. Found while checking it in a second checkout. | The test passes in two checkouts with different paths. |

## Qualification gaps

The checks of the 0.6 baseline confirmed no production P0 defect. BLK-20 was found later and was one, because it hid a result without saying so; it is fixed in the development tree. The following gaps leave required gates open.

| Roadmap | Missing evidence or contract | Closure condition |
| --- | --- | --- |
| CORE-01 / CORE-07 | Decompilation has complete, partial, unsupported, budget-exhausted and error outcomes. The standalone analysis path can return an internal error for cancellation. The public outcome contract still needs to distinguish cancellation across entry points, including export and automation. | Test a cooperative cancel and verify its distinct result, reason and absence of a partial commit across native, JNI, Android and headless/exports. |
| STATE-04 / REL-04 | A local Pixel installation upgraded 0.3 → 0.6 with matching signing keys and launched. Tests also exercised fault recovery. Full old-Program migrations and the restore/edit/export path on each supported upgrade channel remain unqualified. GitHub and locally debug-signed installs use different certificates. | Run J04, J06 and J08 with fixture-only projects and matching signing identities. Check persisted bytes, edits, caches, archive restore and recovery after rejected upgrades. |
| QA-08 / REL-03 / PERF-02 | The signed archives carry both Android host ABIs. Current baseline has no attached device. Prior Pixel results cover ARM64 launch, isolated recovery and Pseudo-C navigation, with no broad optimized release or x86-64 Android smoke. | Run J01–J09 as applicable on declared reference devices. Record Android build, APK digest, timing, memory, cancellation and per-ABI results. |
| SEC-02 / GATE-06 | Seven ASan+UBSan coverage-guided targets now exist for the loader/container, DWARF, PDB, archive, project and protocol surfaces plus a stateful edit/undo/redo run, with declared per-target time, RSS and input-length limits, deterministic seeds, minimization and a replaying regression set. The 2026-12-14 smoke pass (8 min 51 s, 531 s fuzzing) finished with no crash, timeout or sanitizer report. Five harness defects and no product defect were found while writing the targets; two over-strict checks keep their inputs as regression entries. | Run and retain the 24 CPU-hour campaign per surface group after the last substantive change, plus the separate stateful run; review plateau coverage and uncovered paths; minimize and commit any finding as a regression with a semantic test. |
| ISA-04 / ISA-01 | Atomic shape is covered and asserted from the lifted IR, but there is no memory model behind it. Ordering strength is not an IR field, so emission is `acquire`/`release`/`seq_cst` and can be stronger than a relaxed machine access; the A64 exclusive monitor, RISC-V `LR`/`SC`, exclusive pairs (`LDXP`/`STXP`/`CASP`), `LOCK ADC`/`SBB`/`NEG`/bit tests/`CMPXCHG8B`/`16B` and all fences stay intrinsic or explicit-fence barriers. `STXR` status and unsupported-LOCK flags execute as unknown data. | Prove multithread behaviour with an oracle that is not the sequential interpreter (retained lock-step or real-device run over a reservation/litmus corpus), then either model ordering strength as an opcode field or name the stronger-emission bound in the release contract. |

Each fix needs a reproducible regression check and evidence on the revision that closes it. A local workaround used to collect the baseline keeps the corresponding finding open.
