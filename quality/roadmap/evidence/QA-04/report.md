# QA-04 — Production corpus size

On 2026-12-28 Mint statically inspected 530 images from **200 different
source programs**. [Measurements and build metadata](results.json) ·
[Reproduction](../../../corpus/README.md#size-and-coverage-across-profiles) ·
[Source manifests](../../../corpus/programs.json) and
[portable profiles](../../../corpus/portable/manifest.json).
The [Ghidra comparison](ghidra.md) covers every image and records the
18 structural disagreements in six programs.

| Set | Required | Measured |
| --- | ---: | ---: |
| Union, unique source programs | 200 | 200 |
| ELF64 AArch64 LE | 60 | 200 |
| ELF64 x86-64 | 60 | 200 |
| Raw AArch64 LE and x86-64 | 10 each | 10 each |
| ELF32 ARM, Thumb, x86-32 and RV32 | 10 each | 10 each |
| ELF64 RV64 and AArch64 BE | 10 each | 10 each |
| PE32 x86 and PE32+ x64 | 10 each | 10 each |
| Mach-O64 AArch64 and x86-64, Mach-O32 x86-32 | 10 each | 10 each |

The old seven samples alone could not meet the quota. This count excludes them,
as well as every optimization variant of the compiler matrix. One upstream
repository supplies 190 separate standalone programs with their own entry
points. Ten Mint programs each appear on all 15 profiles. Every portable
program overlaps both main sets. A raw mapping and its parent contribute
one source. The quota counts standalone programs, including those from a shared repository.

## Inputs and checks

The [upstream revision](https://github.com/TheAlgorithms/C/tree/e5dad3fa8def3726ec850ca66a7f51521f8ad393)
has a GPLv3 license. The manifest pins that file, the archive and every selected
source. The initial Android compilation survey considered 205 candidates.
Three could not build unchanged with the selected compiler
(`recursive_traversals.c`, `min_heap.c` and `greedy_approach/dijkstra.c`).
Eleven other solutions of the same Project Euler problems and the empty
driver in `create_node.c` were excluded. The final manifest has no skipped
inputs. The qualification reads only selected files and runs no analyzed image.

| Focus | Images | Instructions | CFG blocks | Complete C | Partial C |
| --- | ---: | ---: | ---: | ---: | ---: |
| External AArch64 main | 190 | 12,626 | 1,900 | 37 | 153 |
| External x86-64 main | 190 | 11,058 | 1,374 | 37 | 153 |
| Portable loop helper | 150 | 3,860 | 1,012 | 150 | 0 |
| Total | 530 | 27,544 | 4,286 | 224 | 306 |

All measured functions had zero unmodelled instructions. The external checks
compare Mint against LLVM nm, disassembly inside the ELF symbol and the
expected image headers. Mint produced a body and reason in each partial case.
The first diagnostic identified 273 untyped library contracts, 28 unverified
call signatures, four inferred callee signatures and one suppressed layout
conflict. This is evidence for the explicit fallback contract. It does not
establish exact recovered argument types or behavioral equivalence.

For portable inputs the checks verified loop reachability, typed argument
storage across 130 edits and reopens and rejection of 130 incompatible ABI
changes. All 20 raw mappings rejected out-of-range entries. The ARM ELF
image label also covers Thumb. The interworking bit and decoded widths
distinguish the modes. The ARM graph can contain zero-byte predicate blocks,
accepted only with matching IR. See [details](../../../corpus/portable/README.md).

## Reproduction and failure controls

* The local source tree is based on `86c8648245f1112a5a6738b497ab59608c5b7996`
  with uncommitted changes. Engine ID
  `62b089b255cd381cf8953746e6f91636ffca585b7c39cceff4862cee57b3e4d6`
  matches the recursive digest of 458 inputs, the CMake header and the engine
  library. The toolchain section records the SHA-256 of both host binaries.
  The previous flat quality glob missed nested engine sources.
* NDK r28c (28.2.13676358), Clang/LLD 19.0.1, Apple ld 1167.5 for i386.
  Apple ld warns that i386 is deprecated. Mach-O release builds omit object
  debug maps so timestamps and temporary paths cannot perturb the result.
  Linux core fixtures use freestanding Clang headers on both architectures.
  Header tracing and host qualification passed locally. The earlier
  [general Linux CI failure](../QA-05/report.md#separate-ci-blocker) remains
  a historical result, with no new GitHub Actions run here.
* Standalone and CTest rebuilds in different directories yielded byte-identical
  JSON, SHA-256 `3e86eabf7bfb28a59e4c67a0107870ce184fb807d187669520606f9e3766273f`.
  The initial audit incorrectly excluded raw extraction recipes. A negative
  test now rejects their omission. Every manifest, image and row is required.
* [Quota tests](../../../../tools/tests/test_mint_production_size.py) reject
  renamed sources, stale manifests, repeated binaries, smaller consistent
  sets, mismatched tools, incomplete analysis and misaligned CFG ranges.
  [Portable tests](../../../corpus/portable/test_qualify.py) exercise real
  and disconnected cycles, bad edges and predicated IR exits.
* The check is local static analysis of selected functions. It neither runs
  third-party binaries nor requires device data. The semantic, compiler,
  baseline, performance and release checks remain distinct.
