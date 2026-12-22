# MEM-05 — dependencies of summaries and type evidence

Outcome: one defect reproduced and fixed; the other dependencies were already honoured and are now pinned.

- **Defect.** `Session::decompileReportFor` stored the result of a stopped request. The stop flag withholds
  callee bodies, so later requests received the weaker evidence as if it were current. The result is now
  marked partial and not stored. Fix: `app/src/main/cpp/mint/session.cpp`.
- **Pinned.** Transitive callee bytes, call-graph edges (known and unknown target), callee, transitive and
  caller prototypes, declared ABI, type redefinition, analysis options. Each is compared with an independent
  full analysis; edits are also undone, redone and reopened.
- **Negative control.** With invalidation disabled the comparison reports stale evidence.

Files: `before-fix.log` (first run, one failure), `memory_dependencies.log`, `ctest.log` (ASan+UBSan).

Limits: raw AArch64 fixture; the library case has no matching symbol here (`invalidation` covers a match).
Host only. Reviewed only by the author.
