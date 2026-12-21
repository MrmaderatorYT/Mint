# CORE-07 fallback diagnostics

The decompiler reports a reason, a known address, an analysis stage, and a suggested user action for the five roadmap cases. The native report carries the action through headless output and JNI. The Android Pseudo-C details dialog displays the diagnostic stage and localized advice. Its listing link uses the instruction range verified by the native session.

The report caps diagnostics at 32 rows. Repeated reports with the same stage and reason share the first recorded address.

## Regression coverage

| Case | Expected report | Fixture and assertion |
| --- | --- | --- |
| Unmodeled opcode | `partial`, instruction address, `ir`, `inspect-listing` | `app/hosttest/control_flow_ast_main.cpp` emits a named opaque AArch64 instruction and checks its reason, address, stage and action. |
| Target could not be proved | `partial`, transfer address, `cfg` or `discovery`, `inspect-cfg` | The native AST regression checks that an unresolved successor still emits a trap. `app/hosttest/headless_test.cmake` checks the complete diagnostic on raw x86-64 `jmp rax`. `app/hosttest/jni/PlatformJniProbe.java` checks the stage, action and verified listing range on raw AArch64 `br x0`. |
| Argument binding is ambiguous | `partial`, call address, `abi`, `review-prototype` | The native AST regression uses an authoritative one-argument AArch64 prototype and asserts that an absent reaching value produces both `op_undefined()` and a matching diagnostic. It also supplies a proven reaching value and checks that the warning disappears. |
| Inferred layouts conflict | `partial`, first contributing call address, `types`, `review-type` | `app/hosttest/interprocedural_types_main.cpp` makes local and imported layout evidence disagree and checks both suppression and the matching diagnostic. |
| Stage reaches its budget | `budget-exhausted`, function entry, actual stage, `use-listing-or-ir` | The native AST regression constructs 4,097 blocks to cross the actual 4,096-block cap and checks the outcome, stage, entry and action. `stage_boundary_generated_c` also passes its generated C checks. |

## Observed headless output

The input contains only the two bytes of `jmp rax` at `0x4000`, loaded as raw x86-64. The pre-change host binary `build/qa07/mint_headless` reported the address and reason with the generic stage.

```text
/* partial: Unresolved indirect transfer (0x4000) [analysis=decompile profile=raw-x64 cell=raw_core_decompile contract=production] */
```

The rebuilt host binary reports the same transfer at the CFG stage with the proposed action. It includes the separate discovery diagnostics for the incomplete function and the unproven target.

```text
/* partial: Unresolved indirect transfer (0x4000) [analysis=cfg profile=raw-x64 cell=raw_core_decompile contract=production action=inspect-cfg] */
```

## Host validation

The Debug host build enabled AddressSanitizer and UndefinedBehaviorSanitizer. The following command passed all four tests.

```sh
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
ctest --test-dir build/roadmap-core07 \
  -R '^(control_flow_ast|stage_boundary_generated_c|interprocedural_type_evidence|headless_script)$' \
  --output-on-failure --no-tests=error
```

The OpenJDK 17 host JVM loaded the separately built, unsanitized `mintcore` JNI library. The isolated `PlatformJniProbe.completenessTokens` run passed 15 checks with zero failures. Its raw AArch64 fallback exercised the actual JNI report parser and verified address `0x4000`, instruction end `0x4004`, stage `cfg` and action `inspect-cfg` in the same row.

The complete `PlatformJniProbe` also passed this assertion. The complete run failed a plugin report assertion and stopped when the environment denied the debugger mock's local socket bind.

The test inputs are repository fixtures and locally constructed raw instruction files. Analysis did not execute the input machine code. The Android dialog and localized strings were reviewed on the host without an Android device or emulator run.
