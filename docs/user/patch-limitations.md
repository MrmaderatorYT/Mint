# Patch limitations

A patch in Mint is a validated byte replacement in your overlay. It never writes
to the imported file, and an export writes a new file. This page lists what a
patch can and cannot do, because the gaps are the part that bites.

Status of this page: `verified here` where output is shown; the Android
comparison UI is `documented, unverified here`.

## What a patch is

- An overlay entry at an exact address, with bytes kept in `program.mint` next
  to the original bytes.
- Copy-on-write: the listing, IR, SSA and Pseudo-C read the patched bytes, the
  loader mapping and metadata stay those of the original container.
- Copy-on-export: `Export patched copy` (`Export Program…` in the Ghidra-style
  windows) requires a new file at the storage picker.

## Hard requirements

| Requirement | Failure |
| --- | --- |
| Target must be **uniquely mapped** | `bad-format: patch must be uniquely mapped and file-backed` |
| Target must be **file-backed** | Same message; virtual zero-fill is rejected |
| Target must be **mapped** at all | `not-found: address is not mapped` |
| Patches must not **overlap** each other | `bad-format: patch overlaps another patch` |
| A data definition may not be overwritten by a discovered instruction | Edit rejected; keep one of the two |

The zero-fill rule is the important one. A `.bss` address looks mapped in the
listing, but there are no bytes in the file to point at:

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so summary
26720	seg3 [0x8920, 0x9000) rw- | file-backed 448 / 1760 bytes
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so edit 0x8b00 patch 1f 20 03 d5
mint_headless: bad-format: patch must be uniquely mapped and file-backed
```

`0x8b00` is `1376` bytes past the start of the segment and beyond the 448
file-backed bytes, so it is inside the zero-fill tail and cannot be patched. A
patch can change an existing instruction, constant or initialized data byte;
it cannot create bytes where the file has none.

## What a patch cannot do

- **In-place replacement.** Section sizes and file offsets stay fixed. Instruction
  boundaries and counts can change. A shorter encoding leaves the remaining bytes
  in place. A longer one overwrites the bytes that follow. Check the instruction
  mode and byte count in the preview and review the new listing before export.
- **No metadata rewrite.** No new section, symbol, relocation, export entry,
  program header or load-command change — a patch that lands in a table is
  marked as a boundary, never re-parsed (see the next section).
- **No relocation-aware landing.** Branch targets are written the way you
  assemble them; nothing relocates your bytes for you.
- **No runnable-binary guarantee.** Mint does not link, checksum, sign or execute
  the result. Whether the file still runs is your responsibility, checked in a
  real loader or on a device.
- **No arbitrary rewrite.** `elf64_patch_export` is a production cell; on PE,
  Mach-O, ELF32 and raw the same mechanism exists as experimental.
- **Universal Mach-O: selected slice only.** Offsets are whole-container, but only
  bytes of the selected slice change; other slices are carried through unchanged.

## The assembler is an assembler only

`Assemble patch at current address` and `asm ADDRESS SOURCE` produce fixed-size
instruction bytes for the current address and mode. It is not an object
assembler:

- implemented scalar forms only; FP, SIMD, atomic and system syntax outside the
  supported families is rejected;
- no macros, no directives beyond a bounded data/directive subset, no branch
  relaxation or far-branch rewriting;
- 64 KiB source and 1,024 bytes/instructions per invocation;
- invalid input publishes nothing.

Checked real errors:

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so asm-preview 0x4760 'add mips, x0, x1'
mint_headless: bad-format: assembler: arithmetic register widths (line 1)
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so asm-preview 0x4760 'add x2, x1, x0'
22 00 00 8b
```

Preview does not mutate the Program; `asm` applies. On AArch64 a function entry
must stay 4-byte aligned, and the patch is revalidated when applied.

## Analysis after a patch

Reanalysis is forced or conservative, never silently skipped:

- all affected functions, including shared-code owners, are re-decoded and their
  CFG/index data replaced only if coverage and topology stay valid;
- a direct-branch retarget can keep discovery when membership, decode modes and
  callees are unchanged and no indirect proof depends on the site;
- other control-flow changes, changed type models, incomplete functions and
  unproven cases fall back to full discovery;
- `Reanalyze` always runs full discovery.

Undo/redo uses the same policy, so undo cannot restore a stale CFG.

## Mapped bytes and original-container metadata are two layers

A patch changes the mapped bytes. The container is never re-parsed, so headers,
segment and section lists, symbols, relocations, unwind records and DWARF stay
exactly what the original file declared. Mint names that boundary instead of
letting the patched mapping pass for a freshly read file.

`summary` reports the original-container regions the overlay lands in:

| Landing | What `summary` shows |
| --- | --- |
| Code or plain data | Nothing extra. The normal case, no disclaimer |
| Symbol, string, relocation, dynamic, unwind, hash, stub or debug table | The table names, because those parsed tables are stale |
| Container header, program/section header table, Mach-O load commands | The region names plus `Header patch: ...`: entry point, segment layout, section list and table counts are still the original file's |

The mark is recomputed from the patch list on every open, so it survives reopen
and undo/redo, and it disappears with the patches. Consequences you handle:

- patching `e_entry` (or a PE/Mach-O equivalent) changes the byte in the
  listing, not the entry point discovery starts at — `summary` keeps reporting
  the original one until you re-import;
- patching a `Rela`/`REL` entry leaves the parsed relocation in force, so
  pointer resolution keeps the old addend even though the listing shows new
  bytes;
- patching a symbol table entry renames nothing in the function list.

Re-importing the exported file is how you get metadata that matches the bytes
again: the export writes a new container, and opening it parses it from scratch.

```console
$ ./build/hosttest/mint_headless libmintdemo.so --project demo.mint summary
Format: ELF64 | arm64 | revision 1
Data byte order: little-endian
$ ./build/hosttest/mint_headless libmintdemo.so --project demo.mint --allow-edits edit 0x4e0 patch aa
$ ./build/hosttest/mint_headless libmintdemo.so --project demo.mint summary
Format: ELF64 | arm64 | revision 1
Data byte order: little-endian
Patched bytes land in original-container metadata (not re-read): relocation table .rela.dyn
$ ./build/hosttest/mint_headless libmintdemo.so --project demo.mint --allow-edits edit 0x18 patch 40
$ ./build/hosttest/mint_headless libmintdemo.so --project demo.mint summary
Format: ELF64 | arm64 | revision 1
Data byte order: little-endian
Patched bytes land in original-container metadata (not re-read): ELF64 header relocation table .rela.dyn
Header patch: entry point, segment layout, section list and table counts are still the original file's
```

`0x4e0` is the first `.rela.dyn` entry and `0x18` is `e_entry`, both mapped by the
first segment of this library. The headless process reopens the file per command,
which is why the revision stays `1`; the mark comes from the stored patch list.

## Verify a patch

1. Read the comparison: previous bytes and replacement bytes, with disassembly
   and Pseudo-C of the changed lines.
2. Confirm that the following instructions still decode at the same addresses
   (no partial instruction overwrite).
3. Export, reopen the export, and confirm the bytes survive.
4. Run the file in its real environment before shipping it.

## A patched copy is not a backup

The patched copy contains no overlay: no names, comments, types, prototypes or
the patch list. Back up the project separately — see
[Backup and recovery](backup-and-recovery.md).
