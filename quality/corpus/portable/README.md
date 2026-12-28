# Portable source programs for QA-04

Ten standalone C11 programs cover all 15 production profiles. Their input is
a fixed array accessed through volatile loads. Each program has its own
`main`, observable output, expected result and a helper with a loop. They
belong to Mint under [GPL-3.0-only](../../../LICENSE). The
[manifest](manifest.json) pins the files, their checksums and the full
intersection of the profile sets. The 130 executable files and 20 raw
mappings contribute **ten** programs to the corpus.

## Local qualification

Use a macOS host with the Android NDK r28c toolchain, Apple ld with i386
support, and a built Mint headless tool beside its engine dylib. Supply the
NDK root via `--ndk` or `ANDROID_NDK_HOME` for a non-default installation.
Run the following from the repository root.

```sh
python3 -m unittest quality.corpus.portable.test_qualify
python3 quality/corpus/portable/qualify.py --output build/qa04/portable --mint build/fast/mint_headless
python3 quality/corpus/portable/qualify.py --output build/qa04/portable-rebuild --mint build/fast/mint_headless
cmp build/qa04/portable/results.json build/qa04/portable-rebuild/results.json
```

The runner checks the production matrix and the source digests before
building. It uses the SCOPE-04 recipes, sets the entry point to `main` and
disables unrolling. ELF files retain DWARF. The Mach-O release recipes omit
debug maps because they would embed temporary object paths and timestamps.
The host linker warns that macOS i386 is deprecated. Apple ld is required
for that profile. The output directory contains only local fixtures and
reports. The runner never starts any analyzed program.

Every `results.json` records tool versions, engine hashes, actual per-profile
options, the file and source digests, addresses, coverage and individual
verdicts. An unavailable toolchain, interruption, timeout or failed check
cannot produce a passing report. Builds have a 120 second command limit,
analysis has 60 seconds per command, and each image is limited to 256 KiB.

## What the checks establish

* Independently inspect the image header, match the entry to Mint’s
  discovered caller and check the direct call to a complete helper. Resolve
  ELF helpers by name and check raw addresses against the ELF symbol table.
  PE and Mach-O use the sole direct call from the header entry.
* Verify the decoded listing, a reachable cycle in the bounded CFG, a lift
  with no unmodelled operations, and complete pseudo-C. Zero-byte blocks for
  predicated instructions must have a corresponding IR operation.
* ARM and Thumb share an ELF image architecture in Mint's discovery JSON.
  The report preserves that label in `image_profile`. The target profile uses
  the independent ELF interworking bit and instruction widths in the helper
  listing. Thumb requires at least one 16-bit instruction.
* For each executable, edit the prototype, reopen the project, verify
  argument storage, reject an incompatible convention and reopen again to
  verify unchanged storage. For each raw mapping, compare the extracted
  bytes with the ELF code section and reject an out-of-range entry.

These checks exercise static recovery and state persistence. The expected
numeric output in each source makes the intended computation explicit.
Runtime results, behavioral equivalence, debug import, patches, assembler,
other optimization levels and device behavior have separate coverage.
