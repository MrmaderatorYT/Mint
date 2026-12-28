# AUTO-01 — Automation report compatibility

All 10 selected CTest targets passed on macOS arm64 with Python 3.12 and
the compiled host tool. The run included seven independent JSON consumer
tests, 40 batch tests, eight annotation merge tests, two ELF64
reproducibility suites, three headless command suites and two support
matrix checks. Inputs came from local test fixtures and were never run.

```sh
cmake --build build/fast --target mint_headless -j 2
ctest --test-dir build/fast -V --output-on-failure \
  -R '^(automation_json_contract|headless_batch|headless_summary|headless_script|headless_cancel|production_support_matrix|support_matrix_mirror|annotation_merge|elf64_reproducibility_(aarch64|x86_64))$'
```

## Independent consumer

`app/hosttest/automation_json_test.py` invokes public commands without
importing Mint code. It checks UTF-8, duplicate keys, the keyword subset
used by `docs/production/automation-v1.schema.json`, and cross-field
invariants. It uses the committed support matrix as its source for
listing and decompilation cells. The schema applies to discovery exports,
decompilation queries, batch reports and merge reports.

| Fixture | Observed contract |
| --- | --- |
| Two x86-64 functions above 2⁵³ | The first calls index 1. Both exact entry addresses survived independent parsing. Repeated exports matched byte for byte. Added metadata was accepted. Incorrect version numbers, a boolean version and an invalid edge were rejected. |
| Complete x86-64 function, indirect AArch64 flow, absent address | The query returned `complete`, `partial` and `error` with exit 0. The corresponding decompilation exits were 0, 0 and 1. Profile, cell and contract agreed with the matrix. |
| Missing file, oversized Program, unsupported DEX | Exit 1 produced a single JSON document with `error`, `budget-exhausted` or `unsupported`. Missing CLI arguments returned 2. |
| SIGINT at the pre-rename checkpoint | Exit 130 returned `cancelled`. The incomplete Program stayed unpublished. A clean retry returned the function list. |
| Edit annotations and reopen twice | Unicode, quotes, controls and backslashes survived. An invalid byte became U+FFFD. Both exports were identical and sorted by address and kind. |
| Parallel batch with a missing input and different output caps | Input order held. The valid jobs produced consumable discovery exports at 4 KiB and `output_limit` at 32 bytes. |
| Three real Program overlays | Preview was deterministic. Ordered changes published and reopened correctly. A concurrent edit produced a conflict with exit 1. |

## Compatibility boundary

`docs/user/headless-and-sdk.md` defines v1, unknown-field handling, ordering,
status meanings and exit codes. Human pseudo-C, mixed script output and
syntax errors before command selection do not form a JSON API. The consumer
tests cover the published schema's subset of Draft 2020-12. They do not
claim full JSON Schema validator conformance.
