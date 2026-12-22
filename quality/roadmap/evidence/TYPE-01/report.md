# TYPE-01 — local variables

Outcome: a stack slot gets its source name when debug data proves its place, and the recovered C keeps the
source's result under debug names, user names and user types.

Names come from DWARF only when all of these hold: the frame base is one proven distance from the entry stack
pointer, the variable has one location for the whole function, its size equals the slot, and no other variable
shares the bytes. Otherwise the slot keeps its generated name. A user name always wins over a debug name.

Checks:

- `local_variables` compiles nine functions with plain locals, a reused slot, overlapping widths, an escaping
  address, split live ranges, spills and a structure. On AArch64 and x86-64 at `-O0`, `-O1` and `-O2` every
  recovered body returns what the source returns under UBSan: once with debug names, once with a user name and
  type on each local. 108 bodies in total. A reopened project shows the same text.
- 85 DWARF names are applied at `-O0` on AArch64, x86-64, ARM, i386 and RISC-V. Elements of an array or a
  structure never take the name of the whole object.
- `stack_analysis`, `analysis_depth` and `type_memory_contract` already cover slot promotion, overlap, loops,
  joins, escapes and uninitialized reads on hand-written IR.
- Full suites: see the ledger note.

Defect found and fixed: on 32-bit targets `fp + 0xfffffff8` was not read as `fp - 8`, so ARM and i386 frames had
no named or tracked slots behind the frame pointer.

Limits: variables with a location list (most optimized code) keep generated names. PDB locals are not used.
Values at entry are named by the prototype. Reviewed only by the author.
