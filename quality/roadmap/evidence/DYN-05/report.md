# DYN-05 · MintIR interpreter boundaries

The [host interpreter](../../../../docs/production/interpreter.md) remains experimental. These results
cover the native emulator façade and the same executor used by the lifting and compiler tests.

## Regression evidence

Before this change a long basic block consumed a single step, an unknown condition could take the
last edge, and traps and unknown opcodes fell through. Copying bytes from a loaded image discarded
its permissions. The regression suite observes register and memory effects as well as stop reasons.

| Case in [interpreter_main.cpp](../../../../app/hosttest/interpreter_main.cpp) | Observed behavior |
| --- | --- |
| `budgets` | Zero steps leave the entry untouched. One step writes a register and stops before a store. Three steps reach the return. Ordinary and empty cycles stop. A refused temporary allocates nothing. A fresh invocation after an IR edit loses the old temporary. |
| `branches` | Known true and false paths return different values. An unknown predicate takes neither edge. Invalid successor, missing entry and malformed block ranges have distinct outcomes from step exhaustion. |
| `permissions` | A map survives destruction of the source and binding of the architecture. After remapping, current permissions apply. Read, write, execute, cross-segment, unknown address, wrap, vector and atomic failures preserve the destination. A permitted atomic add commits once. |
| `boundaries` | A trap stops even with debugger continuation. Unsupported opcodes and default intrinsics stop before a following write. Explicit continuation counts the gap and invalidates memory and registers. Indirect calls report explicit inputs. The call budget stops before clobber. Permissions survive opaque effects. |
| Tail transfer | With both call policies an explicit frame allocation and release balances. The transfer leaves the original return slot, stack pointer and unused adjacent slot intact. The existing `tail_call_ir` suite also verifies argument capture. |

## Validation

Release host build with the repository's compiler fixtures enabled. All analyzed images were read
as data. Where a reference was needed the fixture runner built the repository's C source separately
for the host. No connected device, remote backend or external library corpus was used.

```sh
cmake --build build/fast --target mint_interpreter_test mint_tail_call_ir_test mint_native_isa_test \
  mint_floating_atomic_tests mint_big_endian_test mint_riscv_abi_tests mint_aapcs_aggregate_tests \
  mint_arm_neon_tests mint_arm_vfp_tests mint_abi_matrix_test mint_switch_matrix_test \
  mint_memory_trace mint_machine_execution_test
build/fast/mint_interpreter_test
ctest --test-dir build/fast --output-on-failure -R '^(tail_call_ir|native_isa|floating_atomic_semantics|big_endian|riscv_calling_conventions|aapcs_aggregate_storage|aapcs_aggregate_compiler_corpus|riscv_abi_compiler_corpus|arm_neon_semantics|arm_vfp_semantics|abi_matrix|switch_matrix|memory_trace|interpreter_boundaries)$'
ctest --test-dir build/fast -V -R '^machine_execution$'
python3 tools/mint_verify_support_matrix.py
python3 -m unittest tools.tests.test_mint_verify_support_matrix
```

- 188 checks passed in `interpreter_boundaries`. All 15 selected CTests passed across two runs.
- `machine_execution` agreed with the host reference on 209,236 vectors across 16 mode and
  optimization combinations, with zero mismatches. The 1,405 function builds with comparisons
  also produced 2,073 unknown vectors. Seven other builds produced only unknowns and 346
  were skipped for calls or unmodeled instructions. [Per-mode results](results.txt) keep these
  categories separate.
- `native_isa` passed 8,386 checks, `floating_atomic_semantics` passed 15,912 and
  `tail_call_ir` passed 71.
- `memory_trace` compared 26 cases over 32 builds, with 405,484 checks and zero differences.
  Its single-operation replay now checks the actual stop reason.
- Support matrix validation covered 48 target tuples and 528 operation cells. Four verifier tests passed.

The full `native_compiler_corpus` test also requires two NDK runtime libraries and was outside this
fixture-only run. The tests establish IR behavior within the stated bounds. They do not establish
OS fault handling, native instruction fetch widths, thread interleavings or a real callee's effects.
