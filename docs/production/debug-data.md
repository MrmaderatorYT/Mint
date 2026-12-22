# What Mint reads from debug data

Identity checks come first and are described in [debug-identity.md](debug-identity.md). This page says what is
read after them, and what is left out on purpose.

## DWARF

Versions 2 to 5, DWARF32 and DWARF64, both byte orders, zlib sections, an external object, a split object.

| Fact | Behaviour |
| --- | --- |
| Function | All its ranges, not only the first. |
| Inlined call | Name, nesting depth, ranges, and the file and line of the call. |
| Variable | Its place, or one place for each address range. |
| Place | Register, register plus offset, frame base plus offset, address, value at entry, pieces. Nothing is read from a register or memory. |
| Constant in DWARF 2 and 3 | These versions cannot tell a value from an address, so Mint says "constant" and claims no address. |
| Type unit | Resolved through its signature inside the same file. |
| Split DWARF 4 | Ranges come from the linked file, relative to the base in the skeleton unit. |

Left out, always with a warning and with the remaining data kept: supplementary objects (`dwz`), `.dwp`
packages, zstd sections, expressions that need a type stack, bitfield layouts.

## PDB and CodeView

Types with exact layout, procedures with ranges and prototypes, global data, C13 lines, OMAP in the forward
direction only.

- A bitfield is kept as its storage unit (`bits_4`). The names and bit positions are listed under the type.
- `vfptr` is the virtual table pointer, first in a class that introduces one.
- A method prototype starts with `this_`. It is omitted for `thiscall`, for a nonzero `this` adjustment and for
  a class returned through a hidden pointer.
- Code that the compiler marks as having no line has line 0. The line before it does not claim it.
- A class with a virtual base has no fixed layout and is not imported as a type.

Not read: local variables, inlined call sites, C11 lines, type servers.

## C++ tables

`cxx` lists finished virtual tables, construction tables, RTTI and class relationships.

- Every address point has its own offset to top, virtual-base and vcall offsets, and slots.
- A thunk shows its `this` adjustment. When the thunk reads a word of the table, Mint reads the same word and
  shows the sum. If that word is outside the table, the adjustment is `unknown`.
- A construction table is a record of its own (`construction vtable`). It never adds to a class relationship.
- The offset of a virtual base holds for a complete object of that class only. Without a table that proves the
  offset, the table displacement stays as it is, marked `unresolved object offset`.

## Source files

Debug data names files on the machine that built the program. Mint never opens such a path. The user chooses a
folder for a recorded prefix (`source-root FROM TO`, or the prompt in the app); the longest prefix wins.

- The mapped path must stay inside the folder. `..` and links that lead out are refused.
- One address can belong to several source places: two compilation units, or overlapping rows. All are shown.
- A missing file, a file shorter than the line and an address without a line each have their own message.
- The list is saved next to the project as `<project>.sources`. It holds folders of this machine, so it is not
  part of backups or exported projects. A damaged list is ignored and the project still opens.
