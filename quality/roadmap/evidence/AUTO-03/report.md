# AUTO-03 — Batch process lifetime and limits

The macOS arm64 host passed all 40 tests in `headless_batch` with Python 3.12.
The suite includes the AUTO-02 interruption and resume cases. Eight tests
use the compiled `mint_headless`. Test inputs stayed local and were never
executed. The process fixtures only hold locks, wait, allocate memory and
write test data.

```sh
cmake --build build/fast --target mint_headless -j 2
ctest --test-dir build/fast -R '^headless_batch$' -V --output-on-failure
```

## Results

| Check | Observation |
| --- | --- |
| Kill the runner with two active process groups | Both tools and their helpers released their independent shared locks within the three-second assertion window. An additional 10 repetitions passed, covering 20 groups. No incomplete report was published. |
| Let the tool exit with a helper holding its pipes | The supervisor stopped the remaining group member and the job completed successfully. |
| Exceed two seconds or 512 bytes of stdout with a helper alive | The runner recorded `timeout` or `output_limit` and both locks were released. Separate cases check bounded stderr, inherited pipe draining and SIGTERM cancellation. |
| Allocate 80 MiB with a 48 MiB budget | The group stopped, the row reported `failed` and `limit: memory` with the observed peak above budget, and the next job succeeded. Changing the budget on resume was rejected. |
| Run the real tool with a one-byte budget | Only partial output remained and no decompilation status was published. With the default budget a fresh run returned a complete decompilation. |
| Repeated short-lived fixtures | Three runs of 120 jobs with five workers each passed. This covers a macOS race where resident counters disappear just before the OS reports process exit. The supervisor allows up to 100 ms to confirm exit and otherwise fails the job. |

## Scope

The runner owns the only writer of a control pipe. An independent supervisor
observes EOF even after SIGKILL of the runner. It stops the tool's POSIX
process group and reaps the leader. Detached sessions and simultaneous
termination of the supervisor itself fall outside this contract.

The default budget is 1 GiB per tool. The supervisor samples resident bytes
every 20 ms and also checks the OS high-water mark after exit. Short
overshoots are possible. This is a measured per-tool budget with no hard
allocation cap or aggregate guarantee across jobs or helpers. This pass
covered macOS. Linux uses `/proc` and was not run here. Other POSIX hosts
reject explicit memory budgets. The effective budget and supervisor module
participate in the checkpoint fingerprint.
