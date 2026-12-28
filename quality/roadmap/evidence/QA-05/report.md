# QA-05 — Compiler matrix

Mint read all 240 build variants of [one C fixture](../../../../app/hosttest/fixtures/compiler_matrix.c).
All 720 function checks passed. Each build starts from the same source, SHA-256
`41afb6e037527db4f643f98d12e0a2cb287486235260913800d7c2ab08265e69` with LF line endings.
Variants that produce identical machine code still represent one source program for QA-04.

| Target | Compiler and linker | Variants | Function checks |
| --- | --- | ---: | ---: |
| Linux ELF64 AArch64 and x86-64 | GCC 13.3.0, GNU ld.bfd 2.42 | 80 | 240 |
| Linux ELF64 AArch64 and x86-64 | Clang 18.1.3, LLD 18.1.3 | 80 | 240 |
| Windows x64 PE32+ | MSVC 19.44.35230, LINK 14.44.35230 | 40 | 120 |
| Windows x64 PE32+ | clang-cl 19.1.5, lld-link 19.1.5 | 40 | 120 |

Each compiler builds five optimization settings with and without LTO, as an executable and as a shared library,
with and without debug information. GCC and both Clang drivers use O0, O1, O2, O3 and Os.
MSVC uses `/Od`, `/O1`, `/O2`, `/Ox` and `/O2 /Os`. It has no `/O3` switch. MSVC LTO uses `/GL` and `/LTCG`.
The ELF pairs are PIE and shared objects, each with DWARF and a copy stripped with `llvm-strip --strip-all`.
The PE pairs are relocatable EXEs and DLLs linked with dynamic base, each linked with a full PDB or without debug
data. The 40 external PDBs are counted separately. Dynamic symbols and PE exports are retained for address checks.

## What passed

The [test](../../../../app/hosttest/compiler_matrix.py) checks the expected manifest and file digests for both runners.
It reads the machine, file kind, entry point, relocation and debug flags and export addresses with `llvm-readobj`.
It then checks Mint's format and ISA, full analysis, each expected function at its exported address, complete
decompilation and the expected constant, addition or XOR in its return expression. No fixture was executed.
This is static coverage of the compiler and linker combinations. It does not establish semantic equivalence for
arbitrary code or qualify other architectures. The earlier seven-ISA Clang corpus remains separate.

## Reproduction

Use the [Phase C workflow](../../../../.github/workflows/phase-c-compilers.yml) or run these steps from the
repository root. First use a Windows x64 developer command prompt with MSVC and LLVM on PATH.

```bat
python app/hosttest/compiler_matrix.py windows out/compiler
```

Transfer `out/compiler/windows` to the same relative path on Linux. Install native and AArch64 GCC and
binutils, Clang, LLD and LLVM tools, then build the host driver and run the matrix.

```sh
cmake -S app/hosttest -B build/host -G Ninja -DMINT_HOST_SANITIZE=OFF
cmake --build build/host --target mint_headless
python3 app/hosttest/compiler_matrix.py linux out/compiler
python3 app/hosttest/compiler_matrix.py verify out/compiler build/host/mint_headless
```

## Qualification run

[Windows builder](https://github.com/MrmaderatorYT/Mint/actions/runs/52316619299/job/161800401648) and
[Linux builder and verifier](https://github.com/MrmaderatorYT/Mint/actions/runs/52316619299/job/161800870834)
used [389c951](https://github.com/MrmaderatorYT/Mint/commit/389c9512d656e4182c5593ad108fa127ebd9bddb)
on a verification branch based on `393502d`. The branch includes the existing single-line
`ConditionalRun` initialization fix needed by Clang with libstdc++.
The development tree also passed the same checks against the downloaded files. Local negative controls
rejected swapped debug modes on both platforms and a wrong ELF machine.

The Linux and Windows manifest SHA-256 values for this run were
`26fc384171ff33a4624e4f2e7e7003a039a052827c6773e254b1740f7abb5688` and
`cfa051ee49d3decc761cf6752de290859593bfec8e1de86440eb1c4a71045e09`.
The workflow logs a digest per image. Rebuilds may change the bytes, especially PE timestamps and PDB identities.

## Separate CI blocker

The [general host acceptance job](https://github.com/MrmaderatorYT/Mint/actions/runs/52316619450/job/161800497441)
on the same revision failed while generating the existing production corpus. The NDK Clang invocation for
`examples/demo.c` targeting `aarch64-linux-gnu` picked up the host's `/usr/include/stdint.h` and could not find
`bits/libc-header-start.h`. The failure is in `artefacts/host-acceptance/state.log` in the
`mint-quality-report-pr` artifact. The dedicated compiler matrix builds its own freestanding source.
The general host acceptance gate remains open.
