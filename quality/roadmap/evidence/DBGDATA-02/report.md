# DBGDATA-02 — DWARF production matrix

Outcome: functions, ranges, inlined calls, variable places and line rows equal `llvm-dwarfdump` on every tested
combination. Behaviour and limits: `docs/production/debug-data.md`.

`dwarf_matrix` compiles one fixture with location lists, split ranges and nested inlining into 40 files: AArch64,
x86-64, ARM, i386, RISC-V 64 and big-endian AArch64; DWARF 2 to 5; DWARF32 and DWARF64; `-O0` and `-O2`.

| Compared fact | Count |
| --- | --- |
| Functions with all ranges | 240 |
| Inlined calls with ranges, file and line | 400 |
| Variables with place or location list | 1942 |
| Line rows | 4286 |
| Same facts from split data | 120, 200, 984 |

The same facts come from zlib sections and from an external object, for each file. Type units give the same
report as ordinary units (checked by hand for DWARF 4 and 5). A zstd section gives a partial report with a
reason, and functions stay.

Defects found by the matrix and fixed:

- An operand byte was read as an operation: `fbreg -108` contains `0x94`, so the variable lost its place.
- Split DWARF 4 with ranges was refused as damaged.
- Inlined calls were not read at all.
- A constant in DWARF 2 and 3 was shown as an address.

Limits: clang only. `dwz`, `.dwp`, zstd, type-stack expressions and bitfield layouts stay partial with a reason.
Reviewed only by the author.
