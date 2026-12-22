# DBGDATA-03 — PDB and CodeView

State: blocked. The code is done and checked against clang output, but no PDB written by MSVC was available.

`pdb_matrix` compiles one C++ fixture for x86-64, ARM64 and i386 at `-O0` and `-O2` and compares with
`llvm-pdbutil`: 36 types with 120 fields, 30 bitfields, 66 functions with ranges, 30 globals, 159 line rows. 32
prototypes match the source. A class with a virtual base is not given a fixed layout.

`pdb_omap_mapping` covers OMAP: translation only through the forward map, removed and duplicated regions, no
inversion.

Defects found and fixed:

- `long`, `unsigned long` (`DWORD`), `short` and `__int64` were unknown, so structures with them were dropped.
- Bitfields, virtual table pointers and reserved field names dropped the whole structure.
- Methods had no prototype.
- Code without a line was given to the line before it.
- The address of a global was printed as decimal digits after `0x`.

To unblock: PDB files from MSVC (`/Od /Zi` and `/O2 /Zi`) with known sources, compared the same way.
Not read: local variables and inlined call sites. Reviewed only by the author.
