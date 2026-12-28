# PERF-03 · Lazy navigation and bounded render caches

## What is retained

- `app/src/main/cpp/mint/analysis/render_cache.h` caps each of IR text, CFG text and pseudo-C reports at 64 entries and 4 MiB of charged payload. Each pane has independent least-recently-used eviction. A report is charged for its source, scope, diagnostics, source map, layouts and notes. An oversized result is still returned to the caller without being cached.
- `session.cpp` checks the analysis epoch and the address plus function owner on reads. `analysis_session.cpp` invalidates affected owners on local edits and clears affected panes on whole-program changes. The serial-worker trim releases all rendered entries, type header and derived callee bodies. Reopening starts with empty render caches.
- Lua and plugin text queries use background access. A hit can be read without promotion. A miss returns its result without inserting it. This policy controls cache displacement. Worker scheduling and any computation already in progress are separate concerns.
- A function’s decompilation returns a report to the cache. Its full SSA stays local to the computation. The separate callee resolver in `interprocedural_memory_session.cpp` limits retained callee SSA to 4,096 functions and 64,000 instructions. A single resolution additionally checks the combined number of bodies, values and instructions. The 12 MiB combined rendering allowance excludes this working set, allocator and map overhead, transient copies and UI widgets.

## Checks on the local Release host build

The repository-owned, two-function ELF64/AArch64 fixture in `app/hosttest/invalidation_main.cpp` was analyzed as input data. No analyzed program was executed. CTest passed **3/3** in `build/fast` with host sanitizers disabled.

| Test | Observation |
| --- | --- |
| `invalidation` | Discovery built zero rendered artifacts and kept no callee facts. The first navigation built one result per pane. An 80-address read-only Lua scan made 240 render requests without displacing the three foreground views. Each of 20 trim cycles rebuilt exactly one of each view, then reused all three. The comment, revision and undo depth survived. Undo, redo and reopening produced the expected contents. |
| `memory_dependencies` | Existing callee dependency and cancellation regressions passed. |
| `invalidation_headless` | Existing headless invalidation checks passed with the new caches. |

The direct cache cases exercise count pressure, byte pressure with two entries, a nested layout note over budget, stale epochs and a background hit that must leave eviction order unchanged. The host test can be repeated with the following commands.

```sh
cmake --build build/fast -j2 --target mint_invalidation_test mint_memory_dependency_test mint_headless
ctest --test-dir build/fast --output-on-failure -R '^(invalidation|memory_dependencies|invalidation_headless)$'
```

## Remaining acceptance evidence

The 20 cycles verify cold and warm **build counts and output equality**. They supply no Android latency percentiles or two-hour memory trend. Roadmap section 9 still calls for controlled latency measurements, at least two hours of edit/decompile/reopen activity and the Android API 26, intermediate and current release device matrix.

On Android, the SM-T720 passed the three-pane trim and undo checks in [the memory pressure test](../PERF-06/report.md). The [device series](../PERF-02/report.md) covers a small input and cancellation.
