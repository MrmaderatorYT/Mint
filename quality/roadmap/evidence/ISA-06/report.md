# ISA-06 — byte order from loader to export

Outcome: big-endian AArch64 is checked at every stage. Data are big-endian, instructions little-endian.

| Stage | Suite |
| --- | --- |
| Loader, memory reads, relocations, raw import | `big_endian`, `scope04_elf64_aarch64_be_corpus` |
| C++ metadata and exception tables | `big_endian_cxx`, `big_endian_exceptions` |
| DWARF 2-5, 32/64-bit, compressed, split and external | `big_endian_dwarf_*`, `big_endian_external_*` |
| ABI storage | `aapcs_aggregate_compiler_corpus`, `abi_matrix` (`aapcs64-be`: 3 400 probes) |
| Lifted code against its source | `machine_execution` (`aarch64_be`) |
| Patch, reopen, archive, export | `big_endian`, `big_endian_compiler_corpus` |

Defect found and fixed: `ld1`/`st1` with elements wider than a byte loaded lanes in the order of `ldr q`, so
vector results were wrong on big-endian input. `machine_execution` now compares such functions.

Limits: big-endian is supported for AArch64 only; ELF for other big-endian machines is refused.
