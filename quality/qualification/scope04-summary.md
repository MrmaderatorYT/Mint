# SCOPE-04 secondary-profile qualification

Scope: the containers and ISAs that already existed next to the qualified 1.0
core — 32-bit ARM, Thumb, x86-32, RV32, RV64, big-endian AArch64, PE32, PE32+ and
Mach-O (thin and, for 32-bit, the host-linked slices).

Method: `quality/corpus/scope04_verify.py` per family. Each run rebuilds the
family from `quality/corpus/scope04/scope_program.c` into a fresh directory,
compares it with the recorded provenance, and then checks the support-matrix
operations per sample through `mint_headless`: container load, decoded listing,
CFG bounds, per-instruction IR, status-led pseudo-C, authoritative ABI storage,
an assembler round trip and a four-byte patch export. The same process rejects
corrupted container magic, a patch outside the image, an unknown mnemonic and a
foreign calling convention.

Promoted operations are **load, listing, cfg, lift, decompile,
typed_abi_storage**. The scalar assembler stays experimental because it is a
subset, and so do patch export, debug import, interpreter and external debug.

| Profile | Verdict | Evidence |
| --- | --- | --- |
| `elf32-arm-base` | production | `elf32-arm-base/report.md` |
| `elf32-thumb-base` | production | `elf32-thumb-base/report.md` |
| `elf32-x86` | production | `elf32-x86/report.md` |
| `elf32-riscv32` | production | `elf32-riscv32/report.md` |
| `elf64-riscv64` | production | `elf64-riscv64/report.md` |
| `elf64-a64-be` | production | `elf64-a64-be/report.md` |
| `pe32-x86` | production | `pe32-x86/report.md` |
| `pe32plus-x64` | production | `pe32plus-x64/report.md` |
| `macho64-aarch64` | production | `macho64-aarch64/report.md` |
| `macho64-x86-64` | production | `macho64-x86-64/report.md` |
| `macho32-x86-32` | production | `macho32-x86-32/report.md` |
| `pe32plus-a64` | **experimental** | `pe32plus-a64/report.md` |
| `macho32-arm` | **experimental** | `macho32-arm/report.md` |

## Why two profiles stay experimental

- `pe32plus-a64`: the ABI model has no Windows ARM64 convention (`windows_arm64`
  is `unsupported`), so an authoritative prototype cannot be placed and
  `typed_abi_storage` cannot qualify. Load, listing, CFG, lift and decompile do
  pass and are recorded in the report; the profile joins the contract as soon as
  the convention exists.
- `macho32-arm`: ARMv7 Mach-O now qualifies completely, but only after the
  Thumb-mode loader fix below, so it keeps one more run of history before it is
  promoted.

`elf32-arm-vfp`, `elf32-thumb-vfp`, `elf32-riscv32-eq`, `elf64-riscv64-eq`, the
Mach-O universal profiles and the raw secondary profiles keep their shared
experimental cells; the promoted profiles got dedicated cells so a shared cell
cannot drag them in.

## Defects found and fixed

1. **Stripped Thumb ELF decoded as ARM.** `app/src/main/cpp/mint/loader/elf32_image.cpp`
   recorded the Thumb mode only from the entry address, so every function below
   the entry of a stripped image was decoded as ARM (`ands`/`beq` rows came out
   as `andeq pc, r3, #0x11` / `(bad)`). A Thumb-tagged entry now seeds the mode
   for the image. Without the fix, `elf32-thumb-base` could not be promoted.
2. **The same mode gap in ARMv7 Mach-O.** `app/src/main/cpp/mint/loader/macho_image.cpp`
   had the identical entry-only seeding from `LC_UNIXTHREAD`; fixed the same way.

Collision: FMT-01 was editing `app/src/main/cpp/mint/loader/` at the same time
(`elf_image.cpp`, `zip_reader.*`, `dex_image.cpp`, `memory_map.*`,
`elf_image.h`). Both of my edits are one line plus a comment in
`elf32_image.cpp` / `macho_image.cpp`, which FMT-01 did not touch; both files
were re-read immediately before the edit.

## Sanitizer report

See `SANITIZER.md`.
