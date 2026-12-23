# TYPE-04 — Layouts that cross calls

Outcome: the fields behind a pointer now also come from the callees that get it, from the functions that return it
and from all direct callers. This works for every supported calling convention and for pointers into the middle of
an object. Rules and limits: `docs/production/type-memory-contract.md`, section "Layouts that cross calls".

Up to 391 functions of eight stripped libraries, spread over the whole file (`corpus-2026-12-23.txt`):

| Library | Layouts | Fields |
| --- | --- | --- |
| Lua, AArch64 | 546 → 963 | 1614 → 6981 |
| Lua, x86-64 | 554 → 1018 | 1583 → 7143 |
| googletest, AArch64 | 458 → 538 | 1551 → 2316 |
| googletest, x86-64 | 435 → 518 | 1365 → 2000 |
| OpenMP, AArch64 | 333 → 435 | 1625 → 2233 |
| OpenMP, x86-64 | 212 → 264 | 766 → 1084 |
| libc++, AArch64 | 241 → 274 | 825 → 1041 |
| libc++, x86-64 | 290 → 298 | 927 → 1104 |

Eight builds were compared with their own debug information: Lua for AArch64, x86-64, ARM, Thumb, 32-bit x86 and
RISC-V, googletest for AArch64 and x86-64.

- **Fields.** Of 15139 fields that other functions add, 14745 are one member with its exact place and width. The rest
  are 304 beyond the declared type, 51 that cover several members, 31 parts of a member and 8 in padding. The cases
  that were looked at are real: a member of the enclosing object, two members cleared at once, half of a wide member.
- **Kinds.** All 5455 kinds (pointer, fraction, number) agree with the debug information. No sign is claimed for any
  of these fields.
- **No invented unions.** 131 of 3067 objects with a declared type contradict themselves. They are counted and get no
  union. Each of these types holds a union in the source (Lua values and expressions, `std::string`), or the code
  sees the object through the common header `GCObject`.
- **An offset does not begin an object.** `f(p + 16)` moves the fields of `f`; fields can also lie in front of a
  pointer.

Example: `lua-aarch64-stripped.elf` 0x31510 shows `layout via a_x0` with 11 fields of `lua_State`, each with the
function and the instruction that uses it.

Tests (`tests-2026-12-23.log`):

- `layout_propagation_rules`: 4346 checks for eight conventions. Each rule has a case it accepts and one it refuses.
- `layout_propagation_oracle`: random programs whose fields are known. The suite runs 300 programs for each
  convention; separate runs took 480000 programs with 1.9 million functions, no difference.
- `compiled_layouts`: 37 C functions for eight targets at four levels: 1218 layouts; each of 2901 expected fields
  arrives, and no field is wider than its member.
- `interprocedural_type_evidence` (296 checks), `interprocedural_type_session` (264), `type_recovery_semantics` (49).
- 215 variants of the engine with one deliberate mistake each: 213 are caught, the other two change nothing that can
  be observed.

Found on the way and fixed:

- Fields used only in an exception handler were ignored.
- One object that keeps growing in a recursion, or one returned late, took the layouts of all other objects with it.
- A comparison that nobody reads gave a field a sign.
- The memory model could need too many rounds for a pointer in a loop and then knew nothing about the function. On
  32-bit x86 it could name an argument by what a callee returned.
- Registers that a function puts aside a second time ended the model for its callers.

Tried and not kept: a pointer with several values does not give its fields back to each of them. That raised the
contradictions in Lua for AArch64 from 41 to 289 and halved the exact fields.

Limits: a layout is a hypothesis and changes neither memory facts nor declarations. At most 8 callers and 256 fields.
A function that is entered only through a pointer looks like one without other callers. 32-bit x86 rarely gets
layouts from other functions, because the memory model refuses most functions there (BLK-13); incomplete ARM and Thumb
functions show nothing (BLK-14). The Lua samples need 5 and 7 % more instructions than the first baseline, the other
libraries 2 to 26 % fewer, because callee bodies are now kept between decompilations and built faster; the pseudo-C is
the same with and without that (`quality/baselines/host.json`). Reviewed only by the author.

## Corrections after closing

The first run of the new tests with AddressSanitizer found a read behind the end of a list in
`interprocedural_types.cpp`. It happened when a function hands an argument on without a look at it and returns what
comes back. `layout_propagation_rules` has a case for it now (4353 checks); without the fix it fails in the sanitizer
build. No layout of the eight builds above changed.

After the fix nothing is reported by AddressSanitizer and UndefinedBehaviorSanitizer (`sanitizers-2026-12-23.log`):
all host tests, more than 4000 new random programs for each convention, and the decompilation of all 7005 functions of
those eight builds. No function lost its C compared with the state before MEM-03.
