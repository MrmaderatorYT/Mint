# FMT-05 · patched mapped bytes vs. original-container metadata

Owner `roadmap_b_fmt_05`. Task: after patches, separate changed mapped bytes from the
original container's metadata; forbid or mark an unsupported header/fixup patch; never
present the loader state as a freshly parsed patched file. Roadmap §4, DoD §15.

## The problem, reproduced

`ElfImage::applyPatch` (the only patch entry point, reached by both `edit … patch` and
Program reopen) rewrote mapped bytes and left every parsed structure alone. Nothing said
so. With `libmintdemo.so`, whose first segment maps file offset 0:

```console
$ ./build/hosttest/mint_headless libmintdemo.so --project demo.mint --allow-edits edit 0x18 patch 40
$ ./build/hosttest/mint_headless libmintdemo.so --project demo.mint summary
Format: ELF64 | arm64 | revision 1
Data byte order: little-endian
mode=full functions=16 …            # before the change: no metadata line, e_entry overlay invisible
```

`0x18` is `e_entry`. The listing showed the new byte, `entryPoint()` still returned the old
address, and the UI/`summary` looked exactly like a freshly loaded file.

## The boundary

Mapped bytes and container metadata are now two layers, with a vocabulary in
`app/src/main/cpp/mint/patch/patch_boundary.{h,cpp}`:

- `ContainerRegion` — a file range of the *original* container that the loader parsed once.
  Regions are collected lazily from the pristine image before the first overlay and never
  recomputed, so a patch cannot move its own boundary.
- `classifyPatch` — reports whether a landing touches a `header` region and which named
  regions it intersects (a single touched byte on a seam is enough).
- Header landings are **allowed and marked**, not refused: they are useful (an `e_entry`
  or flag tweak) and the mark is what keeps them honest. No format gets a silent pass.

Region sources, all mapped-address only (a table outside every segment cannot be patched
and is dropped):

| Class | Source |
| --- | --- |
| Header | ELF64 ehdr, program header table, section header table; PE headers; Mach-O header + load commands; ELF32 header region |
| Table | symbol/string/relocation/dynamic/hash/note tables, `.eh_frame`/`.ARM.exidx`/`.pdata`/`.xdata`/`__unwind_info`, `.debug_*`/`__debug_*`, `.idata`/`.edata`, `__LINKEDIT`, stub pointer tables |

`ElfImage` exposes `metadataRegions()`, `patchedMetadata()` and `patchedHeader()`; the mark
is cumulative until `resetPatches()`. `Session::memoryBlocksText()` (headless `summary`, the
Android memory-blocks dialog through `MintSession.memoryBlocks()`) prints it:

```console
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

Reopen needs no new persistence: the mark is recomputed from the stored patch list, and the
patched field in `program.mint` is untouched by this change.

## Tests

`app/hosttest/native_loader_main.cpp`, `patchBoundaryTests` and `patchBoundarySessionTests`,
driven by a fixture whose first segment maps file offset 0 (code `0x1100-0x1140`, `.rela` at
`0x1140`, section header table at `0x1400`):

| Assertion | Pair |
| --- | --- |
| Regions captured, sorted; code/data are not regions | positive |
| Code patch applies → `patchedMetadata()` empty, `patchedHeader()` false | **negative** |
| Header patch applies → marked `ELF64 header`, overlay byte visible, `entryPoint()` still `0x1100` | positive + **negative** |
| Section header table patch → `patchedHeader()` and names the table | positive |
| Relocation table patch → names the table, not a header | positive |
| Two-byte patch straddling `0x113f` (code → table) marks the table | boundary |
| `resetPatches()` clears every mark | positive |
| Session: table patch → `summary` names it; reopen → still named | reopen |
| Session: code-only patch → `summary` has no metadata line | **negative** |
| Session: header patch → `summary` prints the header boundary, `entryPoint()` unpatched | **negative** |

Mutation check: with the marking wiring stubbed out (`patchedMetadata_` never filled,
`patchedHeader_` never set) exactly the seven positive/reopen assertions fail and the two
negative ones stay green; restored, all pass.

## Results on this revision

```console
$ ./build/hosttest/mint_native_loader_test
native loader contracts: 2270 checks, 0 failures; truncated-prefix sweeps completed

$ ctest --test-dir build/hosttest -R '^(native_loaders|elf32|pe32|big_endian|assembler|program_platform|program_cache|headless_script)$'
100% tests passed out of 8

$ python3 -m unittest tools.tests.test_mint_verify_support_matrix
Ran 4 tests — OK
$ python3 tools/mint_verify_support_matrix.py
Support matrix: 48 target tuples, 528 operation cells

$ python3 docs/user/check_links.py
```

`program_recovery` is red on this revision for an unrelated in-flight change:
`Session::rollbackImport()` exists but `attachProject` does not call it, so
`a failed import republication is reported as a rolled-back import` fails
(`internal-error: injected derived publication failure at import`, no
`; import rolled back, previous program preserved`). Repro: `./build/hosttest/mint_program_recovery_test`.

## Limits

- PE and Mach-O header regions are bounded by the first section's raw offset, so any
  padding before the first section is marked as a header too. Conservative on purpose.
- ELF32 uses the same first-section bound for the header and takes no precise
  phdr/shdr ranges; on a 32-bit image with no sections nothing is marked.
- Symbol/string table *addresses* are covered through section ranges; PE import tables
  inside `.rdata` and Mach-O symbol tables addressed only by `symtab_command` are not
  distinguished from plain data.
- Symbols reached through `LC_DYLD_*`/PE directories can still be resolved from bytes the
  patch overwrote — the mark says "stale", it does not re-derive.
- Header patches are never refused, so an invalid `e_phoff`/`e_shoff` lands as-is; only the
  original values stay in force until re-import.


## Lead review and current-tree rerun · 2026-12-22

Lead review found two defects that the report above missed; both were reproduced by new tests first (7 failures):

- `classifyPatch` binary-searched on region ends while regions are sorted by start. With nested regions
  (tables inside a header range or `__LINKEDIT`) a patch could lose its mark. Now a bounded linear walk.
- ELF32 header, program header table and section header table were never recorded, contrary to the ELF32
  bullet under "Limits". They are now exact ranges, and that bullet no longer applies.

Tests: `nestedRegionTests`, `patchBoundaryElf32Tests`. `mint_native_loader_test`: 2305 checks, 0 failures.

Full host ctest on this tree (ASan+UBSan): 115/117. The two failures, `production_upstream_elf64_{aarch64,x86_64}`,
need the unfetched upstream corpus manifest and failed identically before these edits.
Per-test list: `quality/roadmap/evidence/FMT-05/ctest-2026-12-22.log`. JNI suite: 270 checks, 0 failures.
