# DBGDATA-04 — C++ tables and RTTI

Outcome: Mint's inventory equals the layouts that clang prints for the same source.

`cxx_layout` compiles nine classes (single, multiple, private and virtual inheritance, a diamond, covariant
results) for AArch64, x86-64, ARM, i386, RISC-V 64 and big-endian AArch64 at `-O0` and `-O2`, and reads
`-fdump-vtable-layouts` and `-fdump-record-layouts` of the same compilation.

| Compared fact | Count |
| --- | --- |
| Finished tables | 108 |
| Construction tables | 60 |
| Slots with method and `this` adjustment | 1416 |
| Plain adjustments | 240 |
| Adjustments through a table word | 372 |
| Direct bases with offset | 120 |

New here: `this` adjustments, the virtual-base and vcall offsets of each address point, and construction tables as
a record kind of their own. A virtual base offset is stated for a complete object only.

`cxx_group_reconstruction` and the Microsoft RTTI suite cover unresolved virtual bases, damaged tables and PMD
values that need a runtime object.

Limits: Itanium tables need symbols. The Microsoft side was checked with clang output only. Reviewed only by the
author.
