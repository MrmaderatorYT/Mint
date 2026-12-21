# FMT-01 — checked arithmetic and container-extent handling in the loaders

Outcome: every size, offset and virtual range a header supplies is checked before it becomes a view,
an address-space segment or an allocation. A range that cannot be represented is dropped with a named
warning instead of silently disappearing from the map; a range that is representable but suspicious is
mapped as declared and reported; truncation always degrades to zero-fill or a dropped table, never to a
view past the file. Zero-fill is readable but not patchable. Nothing above the loader (decode, lifting,
analysis) changed.

## Change

- `app/src/main/cpp/mint/loader/memory_map.{h,cpp}`: `addSegment()` returns `bool` and rejects a zero
  size and a `start + size` wrap explicitly, so a dropping segment is never silent. The map itself is
  the last gate; overlap detection, ordering and `minAddress`/`maxAddress` are unchanged.
- `app/src/main/cpp/mint/loader/elf_image.cpp`:
  - the container magic read returns `kTruncated` for an input shorter than a signature instead of
    `kBadFormat` "unrecognised container";
  - `tableFits()` (subtraction before division) reports a segment/section table that does not fit, and
    both tables are walked with an incrementing cursor instead of `phoff + i * phentsize`, so a header
    pointing near the top of the address space costs the table instead of wrapping the cursor;
  - per `PT_LOAD`: `p_filesz > p_memsz`, a wrapping `p_vaddr + p_memsz` (segment omitted), a non
    power-of-two or incongruent `p_align`, and an `addSegment` rejection are each checked before use;
  - section-table fallback (no `PT_LOAD`) refuses a section whose bytes fall short of `sh_size`;
  - an entry point outside executable or mapped memory is reported;
  - RELR handle/bitmap advancement is bounded by `~Address{0} - 63 * 8`.
- `app/hosttest/native_loader_main.cpp`: new `memoryMapTests()` and `elfFormatTests()` on the existing
  table-driven loader suite, registered in `main()`.
- `app/hosttest/feature_main.cpp`: `rawZip()`/`crcOf()`/`deflatedPayload()` and ZIP inflate cases next
  to the existing ZIP block.
- `README.md`: the loader paragraph now states this policy; the APK row states the extraction checks.

## Policy per anomaly class

| Class | Behaviour | Warning | Test |
| --- | --- | --- | --- |
| `p_vaddr + p_memsz` wraps | segment omitted; nothing enters the map | `… wrapping the address space; omitted` | `wrapping p_vaddr+p_memsz drops the segment` (segments stay 1) |
| `p_filesz` past end of file / segment wholly past it | segment still mapped with the bytes that exist; the rest is zero-fill and stays unpatchable | `… claims more file bytes than the file contains; the mapped tail reads as zero` | same case asserts `viewAt` is 4 bytes, and the wholly-past case asserts `isExecutable`, empty view and a zero read |
| `p_filesz > p_memsz` | mapped; the excess file bytes are clipped by `p_memsz` | `… claims more file bytes than memory; the excess is unreachable` | asserts warning and `data.size() == 0x180` |
| non-power-of-two `p_align`, `p_vaddr % p_align != p_offset % p_align` | mapped as declared (static analysis does not page-align) | `… invalid p_align congruence; mapped as declared` | two cases, non-power-of-two (`0x30`) and incongruent (`offset 0x210`) |
| header shorter than `Ehdr`, empty input | load fails, nothing published | — (`kTruncated`) | plus a full prefix sweep: no prefix may publish a half-parsed image |
| segment/section table past EOF | readable prefix still used; only the table is lost | `program header table is truncated` / `section header table is truncated` | `phoff`/`shoff` at `~0 - 0xf`; with both tables gone the load fails |
| no `PT_LOAD`, fallback section truncated | section skipped, intact sections still provide layout; all-truncated fails | `truncated section … is not used as memory layout` | two cases (one intact section, none intact) |
| entry in mapped-but-data memory / unmapped | image kept and loadable, entry reported (PE and Mach-O refuse instead; zero is a legitimate shared-library entry) | `entry point 0x… is in non-executable memory` / `… is not mapped by any segment` | both, plus a zero entry that must stay silent |
| zero-fill tail | readable as zero, `viewAt` empty, no file offset, patch rejected | — | asserts all four |
| overlap | kept and flagged, ambiguity already blocks patching | — | `overlapping segments are kept and flagged` |
| RELR handle/bitmap past the top | remainder unrepresentable, the rest of the stream stops | `RELR handle/bitmap runs past the address space` | — (unit path only) |

Notes: the alignment check warns rather than drops, unlike the ELF32 loader which omits, because a
congruent mapping is not needed to analyse bytes; the wrap check drops because the map cannot represent
it at all. `p_align` congruence is skipped for `p_align <= 1`.

## ZIP decompression

`ZipReader` already required the local header to agree with the directory, a unique name, the declared
sizes, a decodable stream and the CRC before publishing bytes. The new cases pin that down for deflate:
exact inflate, stream shorter than the declared size, declared size too small, truncated stream,
checksum mismatch, and an entry above the 256 MiB extraction budget (`kTooLarge`, no allocation).

## Verification

Isolated build dir `build/fmt-01`, ASan + UBSan on, `-DMINT_HOST_CORPUS=ON`.

| Command | Result |
| --- | --- |
| `cmake --build build/fmt-01 --target mint_native_loader_test mint_loader_depth_test mint_elf32_test mint_pe32_test mint_feature_test mint_headless mint_probe mint_corpus_test -j8` | exit 0 (`build.log`) |
| `./build/fmt-01/mint_native_loader_test` | 2230 checks, 0 failures (`native_loaders.log`) |
| same, NDK r28c `libc++_shared.so` aarch64 | 2232 checks, 0 failures (`native_loaders_real_arm64.log`) |
| same, NDK r28c `libc++_shared.so` x86_64 | 2232 checks, 0 failures |
| `./build/fmt-01/mint_loader_depth_test` | 250 checks passed (`loader_depth.log`) |
| `./build/fmt-01/mint_elf32_test` | 3975 checks, 0 failures (`elf32.log`) |
| `./build/fmt-01/mint_pe32_test` | 3604 checks passed (`pe32.log`) |
| `./build/fmt-01/mint_feature_test` | `feature tests passed` (`feature.log`) |
| `mint_probe` on the two real libraries | loads clean; 0 loader warnings (`probe_aarch64.log`, `probe_x86_64.log` — the only warnings present are analysis-side) |
| `ctest -R "native_loaders\|loader_depth\|elf32\|pe32\|feature_demo\|elf64\|production_elf64_corpus\|native_compiler_corpus" -E production_upstream` | 13/22 pass, including every loader and every ELF64 semantics test (`ctest.log`) |

Real-library confirmation matters here: the two NDK libraries produce no loader warning at all, so the
new checks add no false positive on ordinary linker output.

Slice state: `elf64_production_semantics_x86_64` is green again after CORE-01's diagnostic-scope text
fix. The nine `scope04_*` tests are red for a reason outside this task (below). `production_elf64_corpus`
failed once in the wave because the engine dylib was being relinked while it ran, and passes on re-run.

## Nine red tests that are not this task

`scope04_elf32_arm_corpus` … `scope04_pe32plus_a64_corpus` (all fail identically, 2 s each):

```
FileNotFoundError: 'quality/corpus/scope04/scope_program.c'
```

The new SCOPE-04 verifier reads a manifest `source` that is repository-relative while CTest runs with the
build dir as working directory, so the path is resolved against `build/fmt-01/`. From the repository root
the same command exits 0 and qualifies both samples (`scope04_cwd_probe.log`: exit 0 from the root, exit 1
from the build dir). Owner: SCOPE-04. Fix is a `ROOT`-relative resolve in
`quality/corpus/scope04_verify.py` (or an absolute path in the manifest).

`production_upstream_elf64_{aarch64,x86_64}` were not run: a fresh build dir has no fetched upstream
corpus (`corpus/upstream/manifest.json`), which needs network.

## Three one-line repairs outside the loader

Needed only to make the tree compile; none touches loader behaviour, which is why they were not expanded
into their own task:

- `app/src/main/cpp/mint/analysis/program.h` — `Program::Checkpoint` used the private `Key`/`State`/`Change`
  aliases before they were declared; moved the aliases above `public:`. Only unblocks the compile of an
  in-flight STATE change.
- `app/src/main/cpp/mint/analysis/interprocedural_prototypes.cpp` — a `bindArgument()` call passed 6
  arguments to a 7-parameter function, and the loop variable was const; passed
  `f->insns[instruction].block` and iterated mutably. ABI-02's own call, mid-edit.
- `app/src/main/cpp/mint/analysis/code_analyzer.cpp` — `std::vector<Address> exits` was declared twice in
  one scope; renamed the `detachEntryCuts` output to `cutExits` and appended it to the existing list.

## Limits

- `p_align` anomalies warn and map; they do not refuse the image, so a loader that needs page congruence
  is not simulated.
- ELF64 now refuses a truncated section in the no-`PT_LOAD` fallback while ELF32 still accepts it; the
  difference is deliberate (left as-is rather than rewriting ELF32).
- The RELR depth guard is conservative: an address handle within 504 bytes of the top ends the stream
  even where a following plain handle would still be representable.
- Overlap stays a flag, not a resolver: `segmentAt` returns a deterministic segment but patching still
  requires a unique mapping.
- Entry-point permission is a warning, not a refusal, so a caller that seeds discovery from the entry can
  still start in data; the diagnostic is the only guard.
- ZIP has no defect behind the new cases: the coverage pins existing validation, and per-entry deflate
  output is still bounded by the declared size, so a stream that inflates larger than declared is
  rejected rather than truncated.
- Malformed input stays unconfirmed as a *product* defect until reproduced; the loader paths here are
  compiler-built fixtures plus two real NDK libraries, not a fuzz campaign (QA-10 owns that).
