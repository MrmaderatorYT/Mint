# PERF-06 · Preserving an active workspace under pressure

Opening a second image previously competed with the existing session without an Android memory check. The worker now reads the system low-memory flag, available bytes and reserve before opening an input. It rejects low memory, invalid values and an input larger than half the headroom. Division avoids overflow. The two-copy allowance estimates a minimum working set. It cannot predict graph complexity or guarantee against system process death. Native budgets remain necessary.

The Activity forwards memory warnings to the ViewModel. Only an unpublished replacement is abandoned on a critical warning. Derived render and callee caches are trimmed on the owning worker. The current session, project, overlay and undo history remain. Repeated callbacks coalesce while a trim is queued. The user sees a localized failure and can open a smaller input.

- Both JVM tests in `MemoryAdmissionTest` passed at exact, oversized and invalid boundaries, including Long.MAX_VALUE.
- On the SM-T720, `WorkspaceOpeningUiTest.criticalMemoryDropsOnlyTheReplacementAndPreservesUndo` delivered a synthetic critical trim while opening another project. It retained the same session and matching pseudo-C, preserved a saved comment and verified undo and redo after the worker drained.
- [The host cache checks](../PERF-03/report.md) verified removal and regeneration over 20 cycles and reopening. [Recovery coverage](../phase-d-device.md) uses separate process-death tests.

No system-wide memory exhaustion was induced. This verifies the admission and trim paths. Measured production peaks and long sessions belong to PERF-02.
