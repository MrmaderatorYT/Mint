# SDK-02 · External C SDK projects

The [five examples](../../../../examples/sdk/README.md) are standalone C11 CMake projects.
Each directory contains its own source and build definition. The
[CTest driver](../../../../app/hosttest/sdk_examples_test.py) copies the public headers into a
temporary include tree. It stages exactly two files per consumer, configures five separate build
directories with warnings treated as errors and installs each module independently.
The projects have no engine link or source-tree include dependency.

## Conformance

The [host test](../../../../app/hosttest/sdk_examples_main.cpp) loads the five installed libraries
through Mint's normal native plugin runtime. It analyzes only synthetic test bytes.

| External project | Positive and negative observations |
| --- | --- |
| Command | Reads the first function's current name. A fresh Session cannot invoke it before an explicit reload. Revocation makes it unavailable again. |
| Pass | Read-only and oversized requests leave the revision unchanged. A permitted rename refreshes a previously rendered function and the command result. Undo restores both original views. Redo persists across project reopen. |
| Decoder | One-byte instructions decode with the expected flow. An unknown byte leaves no stale mnemonic or flow. The decoder alone supplies no lifter. |
| Lifter | A truncated immediate produces no IR. A valid constant assignment reaches the IR and pseudo-C views. The original decoder identity reopens the project. A different decoder cannot reuse that project with identical bytes. |
| ABI | The two integer arguments use offsets 8 and 24 and the result uses 16. The assignment agrees with the declared convention. A third argument or a floating signature is refused. |

Negative cases use **copies** of the external ABI module's metadata and controlled host test
callbacks. Duplicate argument registers and more than 1,024 register records fail before
publication. The corrected descriptor can use the same ID. A fragment declaring 65 operations
becomes one diagnostic intrinsic. A decoder reporting more bytes than its input cannot publish
an instruction.

## Results and CI scope

[Recorded local output](results.txt) shows 68 passing checks with Apple Clang 17.0.0 and the
same 68 passing checks with LLVM Clang 23.1.8. Each run rebuilt and installed all five modules.
The [GitHub Actions workflow](../../../../.github/workflows/sdk-examples.yml) schedules the
same CTest separately for Clang and GNU GCC on Ubuntu. Its YAML parsed locally. No remote
workflow was dispatched or observed. This host's `gcc` resolves to Apple Clang, so GNU GCC
and the hosted Linux runner remain unverified. The global quality levels were unchanged.

```sh
cmake --build build/fast --target mint_sdk_examples_test --parallel 2
MINT_SDK_CC=/usr/bin/clang ctest --test-dir build/fast --no-tests=error -V -R '^sdk_external_examples$'
MINT_SDK_CC=/opt/homebrew/opt/llvm/bin/clang ctest --test-dir build/fast --no-tests=error -V -R '^sdk_external_examples$'
```
