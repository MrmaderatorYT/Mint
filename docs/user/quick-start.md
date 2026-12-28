# Quick start

This page walks one supported file from import to a first patch on both the
Android workspace and the host build. Android steps are
`documented, unverified here`; the headless transcript is `verified here` on
commit `4dcfdf3` with the host engine built from the same tree.

Use `app/src/main/assets/libmintdemo.so` (ELF64, AArch64, little-endian,
not stripped) as the sample. It is inside the qualification core, so what you
see is representative — not a best case.

## Android workspace

1. Open Mint. The Welcome screen offers **Open from device**, **Clone binary**,
   **Saved projects**, **Import options**, **Try example** and the **?** help.
2. Choose **Open from device**, pick `libmintdemo.so`, allow the file access the
   system asks for. Mint copies the file into app-private storage and reopens the
   existing project if the bytes were imported before.
3. The Functions pane lists the symbols the loader seeded. Tap one, or tap a
   Disasm row, to select a function.
4. Read the listing, then switch to IR, Pseudo-C and CFG for that function. Each
   pane keeps the same selection; stale asynchronous results are discarded after
   navigation.
5. Long-press a row to rename a symbol, write a comment or bookmark, define data,
   set a prototype, create a function entry or patch bytes.
6. Use **Log** when something looks wrong. Loader and analysis diagnostics,
   coverage limits and cache fallbacks appear there, and several of them explain
   exactly which step was incomplete.

**Learn** offers [25 offline AArch64 lessons](../../examples/learn/README.md).
Tap **Start** to open the first practice project. Each step has a button that
opens the relevant view. Use **Guide** above the code to reread the current step
or **Next** to move on. Search by name or instruction to revisit a topic. The
catalog remembers your progress and keeps the examples separate from imported files.

## Host build

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so summary
I/MintCore: loaded ELF: arm64, entry 0x0, 23 sections, 49 symbols, 7 relocs
I/MintCore: seeded 16 analysis roots, 16 function boundaries
I/MintCore: analysis: 16 functions, 102 instructions, 29 blocks, 18 edges, 5 incomplete
Format: ELF64 | arm64 | revision 0
Data byte order: little-endian
mode=full functions=16 reason=full native discovery
Derived references: lazy / not built; groups updated=0
0	seg1 [0x0, 0x760) r-- | file-backed 1888 / 1888 bytes
4760	seg2 [0x4760, 0x4920) r-x | file-backed 448 / 448 bytes
8920	seg3 [0x8920, 0x9000) rw- | file-backed 448 / 1760 bytes
```

Note `5 incomplete` and `file-backed 448 / 1760` already: the summary never
pretends the image is fully recovered. Next, list and read a function:

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so functions
0x4760	__on_dlclose	initializer	proven
0x4770	__emutls_unregister_key	symbol	proven
...
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so ir 0x4760
__on_dlclose  (4 machine insns -> 2 ir ops)
  block 0 [0x4760..0x4770)
   0x4768:
    x0 = copy 0x8920:8
   0x476c:
    branch 0x48e0:8
```

Editing needs a project file and `--allow-edits`:

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so --project demo.mint --allow-edits edit 0x4760 patch 1f 20 03 d5
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so --project demo.mint --allow-edits export-patched patched.so
```

`patched.so` is a new file; the asset is untouched. Reopening `demo.mint` shows
the patch again because `--project` persists it. Without `--project` an edit
lives only in that process. See [Patch limitations](patch-limitations.md) and
[Backup and recovery](backup-and-recovery.md).

## Pick the right input

- Production: little-endian ELF64 AArch64 or x86-64 executables and shared
  libraries.
- Production: explicit raw AArch64 or x86-64 mappings with declared
  architecture, base and entry.
- Experimental: everything else — ARM/Thumb, x86-32, RISC-V, big-endian AArch64,
  ELF32, PE, Mach-O and legacy DEX/APK.

[The support matrix page](support-matrix.md) is the binding list. If your
format/ISA pair is not there, expect a refusal or an explicitly partial result,
not silent handling.

## First patch, safely

1. Select a function and check that the address is inside an executable,
   file-backed segment (the memory-block view states which bytes are
   file-backed).
2. Use **Assemble patch** or the hex patch editor, preview, then apply.
3. Read the patch comparison: it marks previous and replacement bytes, with the
   disassembly and Pseudo-C of the affected lines.
4. Export a patched copy, then reopen the export and confirm the bytes and the
   reanalyzed listing. Do this before you rely on the patch.

Interrupted work is recoverable: committed edits stay undoable for the session,
and a failed save never replaces the live model. [Backup and recovery](backup-and-recovery.md)
describes the durable copy.
