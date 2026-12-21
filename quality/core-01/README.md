# CORE-01 — one completeness model, end to end

Task: `CORE-01` (P0, phase B). Roadmap §3, Definition of Done §15.

## The model

Six states, ordered by severity so the worst one owns the report:

| state | token | usable text | meaning |
| --- | --- | --- | --- |
| `kComplete` | `complete` | yes | every instruction and control-flow fact the analysis needed was modelled |
| `kPartial` | `partial` | yes | text is published, one or more facts are unproven |
| `kUnsupported` | `unsupported` | no | well-formed input the selected analysis does not model |
| `kBudgetExhausted` | `budget-exhausted` | no | a work/depth/size or discovery limit stopped the analysis |
| `kError` | `error` | no | malformed or missing input, internal failure |
| `kCancelled` | `cancelled` | no | the caller asked to stop |

`budget-exhausted` and `cancelled` are not errors; `unsupported` is not `partial`.
`DecompileStatus::kCancelled` also drives process exit 130, everything else non-usable exits 1.

## Scope: per analysis, per contract cell

A state is never a verdict on the binary. Every limitation is a pair
`(state, analysis + contract cell + profile + reason)`; the cell is the
`docs/production/support-matrix.json` capability id for the analysis and the resolved
profile. Unlisted inputs resolve to the explicit `unlisted` cell, never a neighbour's.

Reports group by `(analysis, cell)`. A later `complete` sub-analysis cannot lower a
`partial` pair; a `complete` pair elsewhere never erases it. The strongest pair supplies
the report status and its reason.

`Session::completenessScope()` resolves the profile; `app/hosttest/contract_mirror_test.py`
cross-checks the native mirror against the committed matrix in both directions, with
thirteen documented shared-shape exclusions (arm/thumb/riscv `-vfp`/`-eq` twins, Mach-O
fat containers, Windows raw, the Dalvik kinds resolved from input kind).

## Surfaces

| surface | where the state and scope appear | test |
| --- | --- | --- |
| native report | `DecompileReport::status`, `.scope`, `.verdict()`, `.completions()` | `control_flow_ast_main.cpp::completenessStates` |
| rendered text | line 1 `/* Decompilation status: <token> */`, then per limitation `state: reason (0xaddr) [analysis=… profile=… cell=… contract=…]` | same, plus `elf64_production_semantics_test.py` |
| session | `completenessScope()`, `completenessJsonText()`, `exportCompleteness()` | `program_platform_main.cpp::completenessScope`, `::secondaryProfileScope` |
| JNI | 8-field view header (`state`, `reason`, `analysis`, `profile`, `cell`, `contract`) then 6-field limitation rows; every token decodes and re-encodes | `PlatformJniProbe.completenessTokens` |
| headless | `completeness ADDRESS` prints `{state, usable, analysis, profile, cell, contract, entries[]}` and always exits 0 | `elf64_reproducibility_test.py::verify_completeness` |
| JSON export | top-level and per-function `completeness`, `analysis: "discovery"`; DEX export `unsupported` (`analysis: "export-json"`), exit 1 | `elf64_reproducibility_test.py`, `batch_test.py` |
| UI | status line keeps the token and adds `· analysis · cell`; why-dialog opens with the scope line; only `complete` hides the diagnostics affordance | compile check only (see limits) |

The export's verdict is a **discovery** verdict on the `listing` cell. It never claims the
decompiler succeeded, and a partial decompile of a fully discovered function is correctly
`complete` there. DEX decompilation of an out-of-range address is `error`, while the DEX
export is `unsupported` — different analyses, different answers, same file.

## Commands run (revision of this working tree)

```
python3 tools/mint_roadmap.py start CORE-01 --owner roadmap_b_core_01
# native
./build/hosttest/mint_control_flow_ast_test                 # 1489 checks, passed
./build/hosttest/mint_program_platform_test                 # passed
# mirror
python3 app/hosttest/contract_mirror_test.py build/hosttest/mint_headless \
  docs/production/support-matrix.json app/src/main/assets/libmintdemo.so   # 23 rows, 13 exclusions
# headless / JSON / export
ctest --test-dir build/fmt-01 -R elf64_production_semantics  # aarch64 + x86_64 passed
ctest --test-dir build/fmt-01 -R headless_batch              # passed (DEX unsupported exit 1)
ctest --test-dir build/hosttest -R "control_flow_ast|program_platform|elf64_reproducibility|support_matrix_mirror"  # 5/5 passed
# JNI + Java
./gradlew :app:compileDebugJavaWithJavac                     # clean
java -Djava.library.path=build/hostjni -cp build/hostjni/classes PlatformJniProbe  # 250 checks, 0 failures
```

## UI text

- complete: `/* Decompilation status: complete [decompile · elf64_scalar_decompile] */`, no badge.
- partial: same line with `partial`, plus the "Why is this result partial?" button whose dialog
  opens with `Analysis decompile against contract cell elf64_scalar_decompile (production).`
- unsupported / budget exhausted / error / cancelled: their own label, the diagnostics button
  (not the partial-only wording), and the scope line.

## Limits

- No automated UI test asserts the status-line composition; the Android UI is covered by
  compilation only here. `WorkspaceActivity` is exercised by the device journeys.
- The engine mirror still resolves a *loader shape*, so a second profile with the same
  shape is unreachable regardless of the matrix; the exclusions above record that.
- `completeness` always exits 0 by design: the JSON is the answer, and an unavailable address
  is `error` in that JSON.
