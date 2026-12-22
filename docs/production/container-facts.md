# What the loaders record about a container

Applies to `ElfImage` for ELF, PE and Mach-O. The checks named here compare it with the LLVM readers.

## Relocations: a list, not a changed image

- `relocations()` is an inventory. Mint never writes a relocated value into the mapped bytes; the bytes shown are
  the bytes of the file.
- `resolvePointer(slot)` answers what a slot holds after linking at the preferred address. It uses the record of
  that slot: the addend of a relative relocation, the address of a symbol defined in this image, the target of a
  Mach-O rebase. It gives no answer for an import, for a copy relocation, for a thread-local slot and for an
  encoding it does not know. A user patch of the slot wins over the record.
- A slot may have several records. The import wins: a lazy Mach-O pointer is rebased to the binding helper and
  bound to the function, and Mint reports the function.

## Without a section table

An ELF image without sections keeps its symbols, stubs and unwind roots:

- the length of the dynamic symbol table comes from `DT_HASH` or `DT_GNU_HASH`; the distance to the string table
  is used only when neither is readable, and the report says so;
- a PLT stub is recognized by its instructions. The slot it jumps through names the import. Section names only
  narrow the search. Mach-O `__stubs` are read the same way;
- `PT_GNU_EH_FRAME` gives the unwind records.

## Forwarded exports

A PE forwarder and a Mach-O re-export have no address. They are listed with the library and the name they lead to.

## Damaged optional tables

Debug information, unwind and exception tables and the CodeView record are optional. Damage there costs only what
the table says, and the report names the loss. The container headers, the segment table and the mapped ranges are
not optional: an image that contradicts itself there is refused before a program exists.

An ARM64 exception record with a reserved encoding, or with a length that ends in the middle of running code, gives
no function range.

## Checks

| Test | What it compares |
| --- | --- |
| `container_matrix` | 196 images: 5 ELF targets in 11 linker modes with full, stripped and missing section tables; PE for x64, ARM64 and x86; Mach-O for ARM64 and x86-64 with chained and classic fixups, plus every slice of a universal file. Imports, exports, relocations and the pointers behind them, stubs, initializers, unwind ranges, handlers, TLS callbacks and identities have to match `llvm-readobj`, `llvm-objdump` and `llvm-dwarfdump` in both directions. |
| `optional_metadata` | Each optional table of 15 images overwritten in seven ways. Memory map, entry point and the bodies of exported functions stay the same, and every loss has a reason. Broken headers are refused. |

Not covered: images from GNU ld, gold, MSVC `link` and Apple `ld`, `arm64e`, and Mach-O for 32-bit ARM and x86.
Android ARM images have EHABI tables; Mint takes landing pads from them but no function roots, because they do not
say whether a function is ARM or Thumb.
