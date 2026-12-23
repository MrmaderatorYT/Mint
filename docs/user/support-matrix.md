# How to read the support matrix

The matrix is a machine-readable file, [docs/production/support-matrix.json](../production/support-matrix.json).
Each cell is one `format × target ISA × byte order × ABI × operation` combination
with a status, its limits, and the checks that qualify it. It is authoritative:
where this page and the JSON disagree, the JSON wins, and
`tools/mint_verify_support_matrix.py` checks the JSON against the roadmap
contract in CI.

The rule from roadmap §2: **partial support is never called complete.** A
production cell is a tested contract inside its stated limits, not a claim that
every instruction, compiler or platform variant works.

Status of this page: `documented from the matrix, verified by reading it here`.
The mapped checks were not re-executed for this page.

## The three statuses

Taken from the matrix `status_contract`:

| Status | Meaning |
| --- | --- |
| `production` | Required for 1.0 inside the cell limits. The release candidate must pass the mapped tests and journeys. |
| `experimental` | Available inside the stated bounds, outside the required 1.0 operations for that combination. Failures here are allowed to be narrower. |
| `unsupported` | The operation or named ABI is unavailable. Unlisted combinations are unsupported by default (`default_operation_capability: unsupported_tuple`). |

## What is actually production

Only two container combinations and their two raw equivalents:

| Profile | Format / ISA / ABI | Operations with `production` |
| --- | --- | --- |
| `elf64-a64-le` | ELF64, AArch64, little-endian, AAPCS64 | `load`, `listing`, `cfg`, `lift`, `decompile`, `typed_abi_storage`, `assembler`, `patch_export`, `debug_import` |
| `elf64-x64` | ELF64, x86-64, little-endian, SysV64 | the same nine operations |
| `raw-a64-le` | raw, AArch64, little-endian, AAPCS64 | `load`, `listing`, `cfg`, `lift`, `decompile` |
| `raw-x64` | raw, x86-64, little-endian, SysV64 | `load`, `listing`, `cfg`, `lift`, `decompile` |

Even these carry limits that a user meets on the first session. From the cells
themselves:

- `elf64_scalar_lift` — scalar integer and register/stack/branch/call idioms
  only. For x86 shifts, the auxiliary flag and the overflow flag of a count above one
  stay unknown. FP and SIMD are lifted for common families, outside this contract.
- `elf64_scalar_decompile` — supported scalar functions reached through verified
  IR and SSA. Unknown calls and memory effects limit simplification; general
  alias and heap recovery are outside.
- `elf64_aapcs64_storage` / `elf64_sysv64_storage` — authoritative **scalar
  integer and pointer** declarations. FP, aggregate, unnamed variadic and
  automatic stack argument recovery are outside these scalar contracts.
- `cfg_x64` — jump tables of up to 256 entries with proven guards, label groups
  and supported direct tail transfers. Unknown bounds or
  undecodable sites leave incomplete edges.
- `elf64_patch_export` — bounded file-backed replacements and an independent
  copy. No insertion, no write into virtual zero-fill, no metadata rewrite and
  no guarantee the modified binary still runs.
- `elf64_verified_dwarf` — supported embedded DWARF plus explicitly selected
  compatible sidecars with matching identity. Unsupported expressions stay
  partial.

Raw cells are narrower still: one executable mapping, no sections, no symbols,
no relocations, and nothing inferred if you get base or entry wrong beyond the
mapping bounds.

## What is experimental

Every combination below is `experimental` across its operations. It loads and
mostly works, and can still lose an edge or an instruction:

- Big-endian AArch64 ELF64 (`elf64-a64-be`) and big-endian raw AArch64
  (`raw-a64-be`).
- ELF32 ARM/Thumb/x86-32/RISC-V32, ELF64 RISC-V64, raw for the same, with the
  E/Q ABI variants pointing at an unsupported storage cell (below).
- PE32 x86-32, PE32+ x86-64 **and PE32+ AArch64**, and raw x86-32/ARM/Thumb.
- Little-endian Mach-O32/64 and validated universal containers.
- The IR interpreter for every combination (`native_ir_execution`), the external
  debugger (`native_debug`, `native_debug_be`) and all DWARF/PDB/raw/Mach-O
  debug import paths — none of them are production in any cell.
- DEX and APK (`outside_1_0`) for load, listing, flow and pseudo-C.

Examples that surprise people, spelled out:

- PE32+ AArch64 can load, list and decompile code, but
  `typed_abi_storage: windows_arm64` is **unsupported**; the Windows64 matcher is
  x86-64 only. Generic AAPCS64 storage does not make it a Windows ARM64 ABI.
- ARM/Thumb declarations select `aapcs32` (experimental). An ELF that declares
  hard float selects `aapcs32-vfp` (experimental): `f32`, `f64` and aggregates of
  up to four of them use VFP registers. Undeclared functions show no VFP
  parameters; a call of one says that there can be more arguments.
- RISC-V E/Q flags are recognised and rejected; `riscv_eq` is **unsupported**.
- Mach-O load is experimental and there is no dSYM binding: `macho_debug` is
  **unsupported**, so an external debug reader takes ELF or PE-bound PDB
  objects, not dSYM.
- DEX/APK have no interpreter, typed ABI storage, assembler, patch export,
  debug import or debugger.

Refused entirely, independent of the matrix cells
(`explicit_loader_exclusions`): big-endian ELF32; big-endian ELF64 for any ISA
other than AArch64; PE32 with a non-i386 machine; big-endian Mach-O slices even
inside an accepted universal table; big-endian raw data for any ISA other than
AArch64.

## How the status reaches you

The matrix is not a separate document you must consult to see reality:

- The Log and the memory-block report state cache mode, coverage and fallback
  reasons, and the memory-block report labels which bytes are file-backed.
- Every Pseudo-C result starts with `/* Decompilation status: … */` and a
  `partial`/`unsupported`/`budget-exhausted`/`error`/`cancelled` header instead
  of an implicit success. See [Unknown and fallback behaviour](unknown-and-fallback.md).
- The CFG shows incomplete edges rather than filling them.
- The headless `summary` prints `mode=…` and the incomplete-edge count.
- The report an ABI operation produces names register and stack storage
  separately, so an unsupported layout fails visibly.

## Production is still pending

`production_contract.qualification` is `pending` and `release_evidence` is
`null`. The gates are roadmap §16 and
[the acceptance journeys](../production/acceptance-journeys.md). Cell status
does not mean the release candidate passed; it means the operation is required
and has mapped checks.

## Changing the matrix

Status changes follow roadmap §2.2: a promotion needs a cell's mapped tests and
journeys, and a contract change needs its own record with user impact. Do not
edit this page alone — a status that moves here without the JSON is drift.
