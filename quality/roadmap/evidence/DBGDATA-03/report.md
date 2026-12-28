# DBGDATA-03 — PDB and CodeView

Mint imported all eight EXE/PDB pairs generated from the [same C++ source](../../../../app/hosttest/fixtures/pdb_matrix.cpp).
Each import required verified PE/PDB identity. The [comparison](../../../../app/hosttest/pdb_matrix_test.py)
uses `llvm-pdbutil` for complete types, field offsets, storage and bit positions, function ranges, global
addresses and C13 line rows. Prototype expectations come from the declarations in the fixture.

| Producer | Files | Types | Fields | Bitfields | Functions | Globals | Prototypes | Line rows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| MSVC x64, `/Od /Zi` and `/O2 /Zi` | 2 | 12 | 40 | 10 | 25 | 15 | 12 | 59 |
| Clang targeting MSVC x64, ARM64 and i386, `-O0` and `-O2` | 6 | 36 | 120 | 30 | 66 | 30 | 32 | 158 |

The separate [OMAP test](../../../../app/hosttest/pdb_omap_main.cpp) checks forward translation, reordered,
deleted and duplicated regions, gaps, rejected maps, identity and persistent reopen. All 178 checks passed.
It creates an owned temporary directory under the host's temporary root on both macOS and Linux.
A mismatched optimized PDB and unoptimized image were also rejected in a local negative check.

The fixture covers Windows integer types, bitfields, packed structures, virtual table pointers, instance and
static methods, varargs and reserved field names. Mint omits fixed layouts for classes with virtual bases and
omits i386 `thiscall` prototypes. Local variables, inline call sites, C11 lines and type servers remain
outside this comparison. See [debug data](../../../../docs/production/debug-data.md).

## Reproduction

Run [build_msvc_pdb.cmd](../../../../app/hosttest/build_msvc_pdb.cmd) in an x64 Visual Studio developer prompt
from the repository root. Transfer only the two EXE/PDB pairs under `out/pdb` to the same path on the host.
Use a Clang installation with `lld` beside `clang`.

```sh
cmake -S app/hosttest -B build/host -G Ninja -DMINT_HOST_SANITIZE=OFF
cmake --build build/host --target mint_headless mint_pdb_omap_test
ctest --test-dir build/host --output-on-failure --no-tests=error -R '^pdb_omap_mapping$'
python3 app/hosttest/pdb_matrix_test.py build/host/mint_headless "$(command -v clang)" \
  "$(command -v llvm-pdbutil)" app/hosttest/fixtures/pdb_matrix.cpp --msvc out/pdb
```

## Qualification run

[MSVC build](https://github.com/MrmaderatorYT/Mint/actions/runs/52316619299/job/161800401648) and
[static verification](https://github.com/MrmaderatorYT/Mint/actions/runs/52316619299/job/161800870834)
used [389c951](https://github.com/MrmaderatorYT/Mint/commit/389c9512d656e4182c5593ad108fa127ebd9bddb)
on the isolated verification branch. The CI compiler was MSVC 19.44.35230, with LINK 14.44.35230.
The development tree also read the two downloaded MSVC pairs with `llvm-pdbutil` 23 and reran the six
Clang cases with the NDK 28.2.13676358 toolchain. The table reports the CI run with Clang and LLVM 18.1.3.
The NDK produced 159 line rows instead of 158. Both sets matched their respective PDBs exactly.
The generated programs are static inputs only.

The original regression cases cover Windows integer aliases, dropped bitfields and virtual table pointers,
missing method prototypes, gaps without line information and hexadecimal formatting of global addresses.
