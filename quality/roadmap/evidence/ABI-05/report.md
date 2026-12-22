# ABI-05 — prototype and type edits

Outcome: edits rebuild dependent bindings at once, and an explicit prototype that the target cannot map
is reported instead of being read through the default ABI.

## Defects reproduced and fixed

1. `decompile/c_emitter.cpp`: a call to a function with an unmappable declared ABI still read its result
   from the default result register, and the function itself still returned that register, although the
   header said "no positional register guess". Both are now explicit `op_undefined()` with a partial report.
2. `program_session.cpp`: erasing or changing a type could silently leave an explicit by-value prototype
   without an ABI. Such an edit is now refused and names the function.
3. `analysis/interprocedural_prototypes.cpp`: a declaration of another convention supplied width and
   pointer evidence for the caller's default result register. It no longer does.

The rebuild half of the requirement already worked; it is now covered by tests.

## Evidence

- `before-fix.log`: the new suite against the unfixed engine, 15 failures of 90 checks. Not all are engine
  defects: the "caller binds", "caller drops", "aggregate binds" and "rebuilds the by-value binding"
  lines were wrong decimal literals in the test, "type is erasable" followed from the earlier erase, and
  the "no width evidence" check was invalid for this fixture and moved to `interprocedural_prototypes`.
- `prototype_edit.log`: 88 checks, 0 failures after the fix.
- `interprocedural_prototypes`: 126 checks, 0 failures; disabling fix 3 makes it fail.
- `ctest.log`: ASan+UBSan host build, 67 of 70 pass. The other three compile generated C and failed because
  the compiler had no macOS SDK path (`stdio.h` / `libSystem` not found).
- `ctest-sdkroot.log`: the same three pass with `SDKROOT` set.

## Limits

- Host only: no Android build, JNI, device or compiler-corpus run. JNI was not found by this configure.
- Reviewed only by the author; no independent review.
