# Production corpus

## Size and coverage across profiles

The [standalone manifest](programs.json) pins 190 independent C programs from
[TheAlgorithms/C](https://github.com/TheAlgorithms/C/tree/e5dad3fa8def3726ec850ca66a7f51521f8ad393).
Each has its own source, entry point and build. Only one solution per Project
Euler problem is included. The [ten portable programs](portable/README.md)
are original Mint sources. Both cohorts use GPLv3. Every profile in each
manifest contains every source in that manifest.

| Cohort | Distinct programs | Profiles per program | Inspected images |
| --- | ---: | ---: | ---: |
| Standalone Android ELF64 | 190 | 2 | 380 |
| Portable | 10 | 15 | 150 |
| Combined | 200 | 15 in the union | 530 |

AArch64 and x86-64 each get all 200 programs on little-endian ELF64.
The same ten portable sources cover all 13 other profiles, including both
raw mappings, ARM and Thumb separately. Source digests are counted once
across builds. Earlier small, upstream and compiler suites below do not
contribute to these counts.

The default CTest `production_corpus_size_evidence` checks the
[recorded measurements](../roadmap/evidence/QA-04/results.json) offline.
It detects missing, duplicate, relabelled, failed or skipped measurements,
source and manifest drift, unexplained partial results and profile changes.
A historical audit alone cannot qualify another engine build.

For a fresh run, use macOS, Apple ld with i386 support, Android NDK r28c and
a host build of `mint_headless`. Set `NDK` to its installation root. The only
download is an explicit source archive. Keep these data under the ignored
build directory. Do not publish archives, generated code or binaries.

```sh
mkdir -p build/qa04
curl -fL --max-filesize 52428800 https://codeload.github.com/TheAlgorithms/C/tar.gz/e5dad3fa8def3726ec850ca66a7f51521f8ad393 -o build/qa04/c.tar.gz
python3 quality/corpus/production_size.py --archive build/qa04/c.tar.gz \
  --mint build/fast/mint_headless --ndk "$NDK" --output build/qa04/run
python3 quality/corpus/production_size.py --check build/qa04/run/results.json
python3 -m unittest tools.tests.test_mint_production_size quality.corpus.portable.test_qualify
```

Alternatively configure the host build with
`-DMINT_PROGRAMS_ARCHIVE="$PWD/build/qa04/c.tar.gz"` to enable
`production_corpus_size_rebuild` in CTest. A missing archive or tool fails
that test. [Ghidra comparison](ghidra/README.md) uses those same images.

The archive and license must match their SHA-256 digests. Only the named
regular files are read. No upstream build script or sample is run. A changed
archive needs a review of the revision, license and every selected file.
The analyzer and library must stay unchanged and the engine identity must
match the checked-out sources. The resulting report records the actual
toolchain, image digests, selected addresses and measurements.

For the 380 unstripped PIE images, [programs.py](programs.py) compares
`main` with LLVM nm and checks all CFG block boundaries and the instruction
count against LLVM objdump within the symbol. Each entry must make a call
or have multiple blocks. The IR must have no unmodelled instructions.
A partial decompilation requires a usable body and a named reason.
For the portable images the loop helper must decompile completely.
These checks measure static coverage. The independent
[semantic suite](../../docs/production/semantic-suite.md) checks behavior
on source fixtures with defined semantics.

## Core ELF64 fixtures

This set covers two different programs on AArch64 and x86-64 for the two
declared toolchains, Android NDK and Linux GNU. Every tuple is built as an
executable and as a shared library, each with a DWARF4 build and a
`--strip-all` derivative. The workspace demo is built from the library Mint
ships as its example. The standalone record counter adds a stripped entry point
that reaches a separate local function by direct call. Both inputs are built
from repository source. The tests inspect them through Mint's headless
commands. The same two ISAs also get one raw mapping each with an explicitly
declared base and entry.

| Program | Expected behavior in Mint |
| --- | --- |
| Workspace demo shared library | Discover exported functions, recover multi-block bodies, resolve the call to `memcmp`, read the `Header` type and source locations from DWARF. |
| Record counter executable | Discover the ELF entry and its direct-call target, recover the record-processing loop, read the `Record` type and source locations from DWARF. |

[The corpus specification](manifest.json) records each source and its origin,
license, build flags and expected analysis properties. The generated
`corpus/production/manifest.json` in the host build directory records the exact
Clang, LLD, LLVM strip and LLVM nm versions, source SHA-256, binary SHA-256,
target triple, toolchain and flags for **each of the sixteen ELF64 files**.
Stripped entries also name their unstripped parent. The `raw` block records the
extracted `.text` file, its base, entry and symbol addresses, and its digest.
Generated binaries and the output manifest stay in the build directory.
Checksums can change with the toolchain or source. Keep the generated manifest
alongside any distributed copy of this corpus. The generator expands
`${NDK_TOOLCHAIN}` to the selected toolchain directory and maps it to the stable
`ndk` prefix in DWARF, and `${CORPUS}` to this directory.

## Manifest contract

[manifest_check.py](manifest_check.py) makes the manifest a contract instead of
prose. Every program declares `origin`, `license`, `source_sha256`, `format`,
`reason`, `public`, `expect`, `variants`, build flags and `elf_type`; every
target declares `triple`, `abi`, `mint_arch` and `elf_machine`; the top level
declares limits, compiler and strip flags and the `distribution` block. A
generated entry additionally records `sha256`, the variant, its unstripped
parent, the compiler and linker versions and the options it was built with.

`reason` states why the entry earns a place in the corpus and must carry more
than the id. `license` comes from a fixed list; a closed binary that cannot name
one records `proprietary-customer` explicitly. Any missing field, an absent
digest and a digest that no longer matches the file are failures, so an entry
cannot pass by being merely described.

`distribution.public` is the published artifact set and `distribution.private`
holds the withheld ones; every id appears in exactly one list. An entry marked
`public: false` is a closed or customer binary: naming it in `distribution.public`
is the leak the checker rejects, which is what keeps such binaries out of the
public artifacts.

```sh
python3 quality/corpus/manifest_check.py                       # the committed specification
python3 quality/corpus/manifest_check.py build/hosttest/corpus/production/manifest.json \
  --base build/hosttest/corpus/production                      # the built files and their digests
```

CTest runs both as `production_corpus_manifest` and
`production_corpus_manifest_files`, and `verify.py` re-checks the generated
manifest before analysing anything. Sources are hashed against
`--root` (`quality/corpus` by default), so the checker works on a copy of the
manifest as long as the sources stay in place.

## Toolchain limit

The Android half links against the NDK sysroot as usual. The Linux half is an
LLVM `aarch64-linux-gnu`/`x86_64-linux-gnu` freestanding build: no glibc headers
and no dynamic glibc linkage. Both Linux targets set `-ffreestanding` so Clang uses
its own `stdint.h` even on a glibc host. [linux_include/string.h](linux_include/string.h)
declares the single libc function the sample calls, and
`-fno-builtin-memcmp` keeps that call visible instead of folding it to `bcmp`, so
the loader still has an unresolved external symbol to report. A glibc-sysroot
build is a separate, not yet qualified slice.

Use the NDK selected by the host compiler corpus. The first slice is exercised
with Android NDK `28.2.13676358`.

```sh
cmake -S app/hosttest -B build/hosttest -DMINT_HOST_CORPUS=ON \
  -DMINT_CORPUS_NDK=/path/to/ndk/28.2.13676358
cmake --build build/hosttest --target mint_headless
ctest --test-dir build/hosttest --output-on-failure -R '^production_elf64_corpus$'
```

The test rebuilds all samples in a separate output directory and compares the
binary digests and manifests. It checks that stripping removes DWARF and the
static symbol table while leaving the executable entry and `.text` bytes
unchanged. It then qualifies each sample per support-matrix operation: load and
container header, decoded listing rows from the verified entry, CFG block bounds
and minimum shape, per-instruction IR, status-led pseudo-C, authoritative ABI
storage plus an explicit prototype override, an assembler round trip of the
decoded bytes, a four-byte patch export into a fresh copy, and DWARF type/source
presence in debug against its absence when stripped. For stripped inputs it
queries the same function addresses as the debug build. Each stripped image is
analyzed in a separate process using its own metadata.

The same run qualifies both raw mappings, then rejects the declared boundaries:
a raw image without a mapping, an entry outside the mapping or before it, an
unaligned AArch64 entry, a corrupted ELF header, a patch outside the image, an
unknown mnemonic, and a foreign calling convention for each image ABI. Its
`--report` output records the operation counts and the qualified digests under
`quality/qualification/1.0-core/`.

`elf64_reproducibility_aarch64` and `elf64_reproducibility_x86_64` check stable
analysis for these fixtures and explicitly mapped raw scalar code. The tests
compare two independent full analyses with a third process that must report a
validated cache restore. They compare the JSON export, function ordering,
listing, CFG, MintIR, references, provenance and Pseudo-C byte for byte for the
selected functions. Each test uses its own temporary Program files.

`elf64_production_semantics_aarch64` and `elf64_production_semantics_x86_64`
exercise compiler-generated ELF64 through headless analysis. They check lowered
scalar widths against an independent oracle and inspect how the analyzer reports
unknown effects. The target ELF is only read by the analyzer. The tests execute
generated C only for the supported scalar fixture. Build
`mint_elf64_semantics_fixtures` to run these tests with CTest, or use
`app/hosttest/run.sh ci` to include them and the support matrix validation.

## Upstream Android inputs

The [upstream specification](upstream_manifest.json) adds fourteen ELF64
inputs across AArch64 and x86-64. The installed NDK supplies the three
runtime artifacts and the GoogleTest sources. The Lua sources come from the
upstream release already vendored by Mint.

| Source project or component | Input and independent reference checks |
| --- | --- |
| LLVM libc++ and libc++abi | The Android shared runtime as shipped. Locate the demangler and termination exports. |
| LLVM OpenMP | The Android runtime as shipped. Resolve the versioned thread-count exports to their shared entry addresses. |
| LLVM compiler-rt | The minimal UBSan shared runtime as shipped. Locate the arithmetic diagnostic handlers. |
| Lua | The upstream Lua CLI and standard libraries, rebuilt as a PIE with DWARF4 and stripped variants. Locate `main` and public C API exports. |
| GoogleTest | The framework and its upstream sample 1 test executable, rebuilt as a PIE with DWARF4 and stripped variants. Locate `main`, the sample's two algorithms and `testing::UnitTest::Run()`. |

The three shipped artifacts come from separate LLVM components. For the
roadmap's independent upstream-project quota, count LLVM once, plus Lua and
GoogleTest. The original Mint fixtures are separate source samples. The two
architectures and two build variants of one project do not increase the
upstream-project count.

The generated `corpus/upstream/manifest.json` records the selected NDK
revision, tool versions, license and its hash, binary hash, ABI and exports.
For rebuilt programs it records source hashes, flags and stripped-parent
relationships. For shipped binaries it records the package path and the hash
of the original bytes. The package determines their original build flags.
The test rebuilds the manifest in a separate directory and compares all
hashes. It verifies ELF headers and executable code independently of Mint,
uses `llvm-nm` to find exported entry addresses, and checks that Mint found a
function with decoded instructions and blocks at each address. This is a
structural oracle for upstream libraries and executables. The separate ELF64
semantic tests execute controlled generated C against selected source-level
oracles.

```sh
cmake -S app/hosttest -B build/hosttest -DMINT_HOST_CORPUS=ON \
  -DMINT_CORPUS_NDK=/path/to/ndk/28.2.13676358
cmake --build build/hosttest --parallel --target mint_headless mint_production_upstream_corpus_files
ctest --test-dir build/hosttest --output-on-failure -R '^production_upstream_elf64_'
```

`mint_host_tools` also builds the upstream corpus. The two qualification
tests allow up to five minutes per analysis command for the larger binaries.
All inputs stay on the host and are analyzed as files. Generated binaries
and provenance manifests stay in the build directory.

## Secondary container/ISA corpus

[scope04_manifest.json](scope04_manifest.json) covers the formats and ISAs that
stay outside the 1.0 core: ELF32 ARM, Thumb, x86-32, RV32, ELF64 RV64,
big-endian AArch64, PE32, PE32+, 64-bit Mach-O and — from the host `ld` only —
32-bit Mach-O. One freestanding program
([scope04/scope_program.c](scope04/scope_program.c)) is built per family with the
NDK toolchain, so the fixtures do not depend on the host SDK; ELF families also
get a `--strip-all` derivative. Nothing is executed.

`scope04_verify.py` rebuilds the family in a separate directory, compares the
result with the recorded digests and then qualifies the support-matrix
operations per sample: load, listing, CFG bounds, IR, status-led pseudo-C,
authoritative ABI storage, an assembler round trip and a four-byte patch export,
plus corrupted magic, an unmapped patch, an unknown mnemonic and a foreign
calling convention as rejections. Its `--report` output records the operation
counts and the qualified digests under `quality/qualification/<profile>/`, and
`quality/qualification/scope04-summary.md` carries the per-profile verdict.

```sh
ctest --test-dir build/hosttest --output-on-failure -R '^scope04_'
```

`scope04_matrix.py` writes the qualification into the support matrix: only
load/listing/cfg/lift/decompile/typed_abi_storage are promoted, the assembler
stays experimental because it is a subset, and a profile that cannot meet the set
stays `experimental` with its reason. The promoted profiles get dedicated cells,
so the shared `native_*`, `lift_*` and ABI cells keep serving everything else.
