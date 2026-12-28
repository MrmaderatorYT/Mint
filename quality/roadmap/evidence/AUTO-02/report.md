# AUTO-02 — Batch checkpoint and resume

The POSIX host suite passed on macOS arm64 with Python 3.12. CTest ran all
36 tests in `app/hosttest/batch_test.py`, including seven with the compiled
`mint_headless`. The inputs were local test fixtures. No input was executed.

```sh
cmake --build build/fast --target mint_headless -j 4
ctest --test-dir build/fast -R '^headless_batch$' -V --output-on-failure
```

## Observed results

| Exercise | Result |
| --- | --- |
| Decompile four x86-64 fixtures with Mint and resume with two workers | The unchanged row was identical. Replacing a file with identical bytes, deleting stdout and modifying stderr each forced a fresh attempt. All four reports were complete with matching output bytes. |
| Kill the runner after its first SQLite commit and resume | The first output survived with the same name. The remaining job finished on retry. |
| Mutate a queued input, an active input, or an input already reused by an earlier row | Queued work never started. An active rewrite, even with restored bytes and mtime, produced a failed partial. A later edit removed the stale links and analysis status from the report. Retry reran the stale row and retained the valid one. |
| Change the adjacent library during the batch | Completed outputs were quarantined as partials. No queued job started with the changed engine. A stable retry succeeded. |
| Modify stderr before commit or after reuse, or cross-reference duplicate jobs | The changed stream failed verification. Duplicate paths could only reuse their own pair of artifacts. |
| Change the tool, library, environment, or working directory between runs | The previous attempt was ineligible. The environment was represented by a combined digest. |
| Change command, address, mapping, timeout or stream limit, or corrupt the database | The runner returned 2 and left the previous report in place. |

The runner stores per-job snapshot fingerprints and hashes both streams as
received. It checks those hashes against regular files and rechecks file
identity after the workers finish. The controlled child in the interruption
and mutation tests changes only files in the temporary test directory.

## Boundaries

This requires reliable file identities and change timestamps on local storage.
The advisory lock serializes Mint runners. External writers must keep the
files stable during publication. The runner cannot lock arbitrary input
directories or track every system library. A hard interruption can leave the
previous report visible until a successful retry publishes its replacement.
Process lifetime after termination is tracked separately by AUTO-03.
