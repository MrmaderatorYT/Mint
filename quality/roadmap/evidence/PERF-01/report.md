# PERF-01 — Native analysis budgets

## What changed

The internal policy in `app/src/main/cpp/mint/base/analysis_budget.h`
provides limits for input and decompression, ELF tables, graph discovery,
SSA, type recovery and output. `docs/user/headless-and-sdk.md` lists the
defaults and the unit each applies to. Public session and graph layouts
are unchanged.

* Mapping and ZIP extraction preserve a `too-large` diagnosis. Compressed
  DWARF sections share an aggregate byte allowance. Mach-O name inflation
  keeps its own smaller ceiling. ELF32 and ELF64 symbol and relocation
  readers report omitted rows, including expanded relocations.
* Discovery charges normal and exceptional edges. New graphs, restored
  snapshots and edit rebuilds use the same policy. Omitted discovery work
  and ELF table truncation mark the whole JSON document
  `budget-exhausted`, even when the functions retained are complete.
  The cache key incorporates graph, table and type limits. Summary
  diagnostics show usage, the relevant limits and exhaustion reasons.
* SSA charges input, clobber, return and phi links. The three liveness
  matrices share a byte cap. Liveness and alias rounds have independent
  counters. Failure clears unfinished results. Interprocedural type
  recovery respects the policy and the caller's lower bounds.
* Discovery JSON and pseudo-C enforce byte limits. A failed emission
  yields a diagnostic and no usable truncated body. The CLI consumes
  the verdict from the actual JSON write.

## Host verification

All 18 selected CTest targets passed in 51.92 seconds on macOS arm64
with Python 3.12. They included the 40 batch tests and seven independent
automation contract tests. No analyzed input was run. The following
commands use an already configured host build.

```sh
cmake --build build/fast -j 2 --target mint_elf32_test mint_dwarf_test mint_headless \
  mint_analysis_budget_test mint_ssa_test mint_ssa_depth_test mint_program_cache_test \
  mint_native_loader_test mint_interprocedural_types_test mint_interprocedural_type_session_test \
  mint_arm64_switch_test mint_x86_switch_test mint_expression_depth_test
ctest --test-dir build/fast -V --output-on-failure \
  -R '^(elf32|analysis_budget|dwarf|headless_batch|headless_summary|headless_script|ssa_opaque_join|ssa_depth|expression_depth|program_cache|native_loaders|interprocedural_type_evidence|interprocedural_type_session|x86_pic_switch|arm64_guarded_switch|automation_json_contract|elf64_reproducibility_(aarch64|x86_64))$'
```

`app/hosttest/analysis_budget_test.py` writes synthetic raw bytes, two
small ELF images and a deflated APK containing a 112-byte DEX. Its host
driver `app/hosttest/analysis_budget_main.cpp` lowers limits on the
calling thread and uses the normal session, graph restore, project,
decompile and export paths.

* The exact raw file size, two functions, seven instructions, three CFG
  edges and exact JSON byte count preserve the original export. Short
  mapping and edge allowances fail without a usable graph. The restore
  path also rejects the over-budget graph.
* ZIP extraction accepts 112 bytes and rejects 111 as the limit. Each
  ELF class admits exactly two dynamic symbols and one relocation.
  Lowering either allowance by one yields a distinct diagnostic.
* Function, instruction and convergence limits survive annotation edits
  and project reopen. A retry at normal limits recovers the complete
  discovery and the saved comment.
* Python parses twelve JSON documents independently. It checks each
  exhaustion reason, including SSA links, matrix storage, iteration,
  both output formats and both ELF classes. A rejected JSON export must
  lack the normal function list. A later successful export must match
  the original bytes.

## Limits of the evidence

These are resource-specific limits. They do not bound total process RSS.
The tests lower thresholds to exercise exact boundaries with small data.
They do not measure production-scale memory, time an Android session or
prove coverage of every ancillary parser and text-only renderer. The
other performance tasks track the device, latency and duration gates.
