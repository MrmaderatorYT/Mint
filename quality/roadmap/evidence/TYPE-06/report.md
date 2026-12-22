# TYPE-06 — types do not weaken memory semantics

Outcome: the memory model was already independent of types; the C emitted from typed output was not.
Three defects were reproduced and fixed.

1. `types/data_type_manager.cpp`: fields of different declared structs were noalias to an optimizing C
   compiler. For two parameters naming one object the generated function returned a stale value at `-O2`.
   Exported aggregates now carry `may_alias`.
2. `decompile/c_emitter.cpp`: a local or stack byte typed `bool` was declared as C `bool`, so storing 2, 128
   or 255 wrote 1. It is now declared as `uint8_t`.
3. `decompile/expr_builder.cpp`: a local typed `i8` or `char` turned a zero extension into a sign extension.
   Reads now go through the unsigned storage type.

## Evidence

- `before-fix.log`: the new suite and its generated C against the engine before these fixes.
- `type_memory.log`: 25 combinations of caller and callee declarations keep identical memory evidence, all
  three loads and the store. This matrix also passed before the fixes.
- `type_memory_generated_c` runs the generated C at `-O0` and `-O2`.
- `ctest.log`: 72 of 72 host tests pass, ASan+UBSan, `SDKROOT` set.

## Limits

- The matrix uses AArch64 IR fixtures; no compiler corpus, Android build, JNI or device run.
- Generated C was run with Apple clang only.
- Reviewed only by the author; no independent review.
