# UX-05 — Patch review and validation

## Host checks

All six selected CTest targets passed on macOS arm64. Inputs were local
Mint fixtures, read as data only.

```sh
cmake --build build/fast -j 2 --target mint_headless mint_assembler_test mint_elf32_test \
  mint_program_cache_test mint_analysis_memory_test mint_program_recovery_test mint_program_state_test
MINT_STATE_STEPS=100 ctest --test-dir build/fast -V --output-on-failure \
  -R '^(assembler|elf32|analysis_memory|program_cache|program_recovery|program_state)$'
```

* `assembler` passed 496 checks. Unsupported architectures (unknown and
  Dalvik), invalid operands, unresolved targets, alignment and size
  errors leave a prefilled output buffer unchanged. Positive tests check
  exact bytes and symbol resolution. `elf32` includes a Thumb edit in
  a mixed-mode image and snapshot restore.
* `program_state` ran 100 steps with seed 89781559024145, including 94
  accepted and six refused actions, eight reopens and five full reopens.
  `analysis_memory` compares flows after edits to a fresh analysis.
  `program_cache` and `program_recovery` cover cache reuse, undo/redo,
  export refusal, short writes and interrupted publication.
* `PatchComparisonTest` passed all three tests under JUnit 4.13.2 and
  JDK 17. They distinguish no change from unavailable capture, check
  changed lines and count bytes when a patch is removed.

## Instruction length changes

Two independent `mint_headless` runs used the 21-byte branch fixture from
`app/hosttest/analysis_budget_test.py`, each with a fresh project and
`--raw x86-64 0x1000 0x1000`. Raw assembly and export remain experimental
in the support matrix.

| Address | Original width | Assembly | Encoded width | First following decoded address |
| --- | ---: | --- | ---: | --- |
| `0x1000` | 5 | `nop` | 1 | `0x1001` |
| `0x1005` | 2 | `mov eax,1` | 5 | `0x100a` |

Preview preserved the original listing. A single script applied each
change, exported a copy, undid it, exported again, redid it and exported
a third time. The first and third files matched the exact replacement
range. The undo export and original input matched the baseline. Each
reopened listing differed from the original and matched a fresh analysis
of its exported file. An unknown mnemonic, mismatched operand widths,
an unmapped address and an overrun at the last byte were then refused
on both projects. Each refusal left the project file and listing intact.

## Android source review and remaining evidence

The initial preview omitted mode and previous instruction width. The
updated `WorkspaceActivity` and `PatchDialogCode` show canonical address,
mode, old and new bytes, replacement size and shorter, longer or unknown
width guidance. JNI checks for an exact decoded instruction start.
Confirmation rechecks the revision, mode and encoding. The comparison
captures the larger of the existing and replacement byte spans, with a
listing and pseudo-C diff for the original containing function. It offers
undo and export for an eligible review. That diff alone cannot establish
coverage of all affected functions.

The Android review here was static. `PatchReviewDeviceTest` and
`PatchedExportProviderFaultTest` contain device checks. Release UI journey
J03 still requires separate device evidence for code and table edits,
undo, redo, reopen and a fresh analysis comparison.
