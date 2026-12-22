# ISA-05 — ARM/Thumb predication, mode changes and RISC-V representation

Outcome: conditional instructions keep their condition, and mode and ABI facts come from the file.

- **Predication.** Register writes, loads, stores, calls (`blxeq` in both modes), `bx`, `pop {pc}` and
  `ldr pc` under a condition or in an IT block: `native_isa`, `arm_vfp_semantics`, `computed_transfers`.
  A conditional return keeps both paths and is no longer a partial result.
- **Interworking.** Pointer tags, `blx` targets, mapping symbols: `elf32`, `indirect_flow`.
- **RISC-V.** XLEN, compressed forms, `e_flags` float ABI, NaN boxing, E/Q refusal: `riscv_calling_conventions`,
  `riscv_abi_compiler_corpus`, `abi_matrix`. Zba, Zbb and Zbs are lifted.
- **Hard-float ARM.** The EABI5 flag selects `aapcs32-vfp`, which is now implemented.

Defect fixed: a stale Capstone alias after `pop` made a following instruction that mentions `pc` look like a
return, so the rest of the function was cut off.

Unsupported and named so: RISC-V E, Q and V, and ARM/Thumb PE.
