# DIFF-01 · Function candidates and ambiguity

## Comparison contract

`app/src/main/cpp/mint/version/binary_diff.cpp` considers unique linkage names, then complete normalized decoded bodies and CFGs, then a bounded scalar-return comparison for the remaining functions. Exact and normalized labels describe the evidence for an automatic candidate. Byte differences alone do not establish a change in behavior.

A scalar candidate compares the expression reaching the integer result register in short, single-block, little-endian AArch64 or x86-64 leaves in ELF64 or explicit raw mappings. The comparison uses validated instructions and checked Mint IR. It preserves input register identities, operand widths, constants, operation and operand order for subtraction. It follows local copies and zero extension, ignores NOPs and orders the operands of commutative integer operations. The result covers one scalar return value only. Flags, ABI equivalence and other observable behavior remain unverified.

The fallback requires a plain return, at most 32 machine instructions, up to 1,024 IR operations and temporaries each, and expressions at most 1,024 bytes. Calls, data loads and stores, unknown instructions, unsupported register writes or expressions, and more complex control flow receive no scalar hint. The existing strict comparison remains available. Duplicate groups stay ambiguous in either direction. A weaker hint cannot resolve a stronger ambiguity. Unmatched counts continue to include ambiguous functions.

The separate confirmation record in `version_tracking.cpp` pins the source and target identities and decoded fingerprints. The new hint never enters those fingerprints or the instruction correspondence rules. A candidate alone cannot authorize a transfer. Explicit confirmation still leaves individual edits subject to the existing proof and conflict checks.

## Verification

The Release host run used Mint-owned local fixtures. The test tools analyze the images as data. No analyzed file was executed.

| CTest | Result |
| --- | --- |
| `version_tracking` | 718 checks passed. Includes stripped synthetic ELF64 images with different file offsets and virtual addresses, raw mappings, repeated comparisons, one-to-many and many-to-one ties, manual confirmation, persisted identities, instruction anchors, conflicts and undo. |
| `pointer_exits` | 68 images, 26 functions, 7 version comparisons, zero problems. Includes the moved linkage stubs and altered bindings from BLK-101. |
| `loader_depth` | 30,757 checks passed, including linkage slot and library/version binding checks. |

`app/hosttest/version_tracking_main.cpp` compares the same integer sum after changing the scratch register and swapping the operands, removing a move, or adding an x86 NOP. Negative cases change the live input, arithmetic operation, order of subtraction, result width, return stack cleanup or memory effects. The full Session comparison interface was checked from diff through preview, explicit confirmation and another preview. A changed instruction with only a matching scalar result yielded zero applicable edits.

```sh
cmake --build build/fast -j2 --target mint_version_tracking_test mint_headless mint_loader_depth_test
ctest --test-dir build/fast --output-on-failure -V -R '^(pointer_exits|loader_depth|version_tracking)$'
```

This report covers the version comparison and transfer corpus. Device UI, backend sessions, batch recovery and independent JSON consumers have separate acceptance evidence.
