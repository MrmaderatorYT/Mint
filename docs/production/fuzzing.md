# Fuzzing the untrusted-input parsers

SEC-02 requires coverage-guided fuzz targets for every parser family that reads
user files, plus a separate stateful run over edit sequences, with coverage
feedback, minimized reproducers and declared time and memory limits. This page
describes the harness. It does not claim the RC campaign: the campaign length is
a separate gate condition and stays open until it has actually been run.

## Targets

Seven libFuzzer targets, each with its own seed corpus, deterministic seed,
wall-clock budget, RSS limit, per-input timeout and input-length cap. Limits are
declared once in [driver.py](../../app/hosttest/fuzz/driver.py) and reviewed
there; the numbers are the smoke budget, not the campaign budget.

| Target | Surface under test | Seed corpus | `max_total_time` | `rss_limit_mb` | `timeout` | `max_len` |
| --- | --- | --- | --- | --- | --- | --- |
| `container` | ELF64, ELF32, PE32+, Mach-O64 and DEX loading, APK extraction, ELF64 DWARF over a loaded image | `corpus/container` | 90 s | 2048 | 15 s | 1 MiB |
| `debug` | DWARF debug object: units, DIEs, ranges, line programs | `corpus/debug` | 90 s | 2048 | 15 s | 256 KiB |
| `pdb` | MSF7/DBI/TPI PDB import and C13 CodeView source lines | `corpus/pdb` | 90 s | 2048 | 15 s | 256 KiB |
| `archive` | ZIP central directory, duplicate/extent checks, local-header agreement, both methods, CRC, nested archives | `corpus/archive` | 60 s | 1024 | 15 s | 256 KiB |
| `project` | `MINTPR` project file, plus a write/read round-trip oracle | `corpus/project` | 60 s | 1024 | 15 s | 64 KiB |
| `protocol` | RSP packet streams, DAP frame and JSON streams, RSP library-list and target-description XML | `corpus/protocol` | 60 s | 1024 | 15 s | 64 KiB |
| `stateful` | Edit / undo / redo sequences against a live `Program` | `corpus/stateful` | 60 s | 1024 | 20 s | 4 KiB |

Every target is ASan + UBSan instrumented and aborts with the check text on a
violated invariant, so a harness assertion is minimized and replayed exactly like
a sanitizer report.

### Input contracts

The targets are small on purpose; a target that knows its own contract can assert
more than "no crash".

- `container` dispatches on magic (`dex\n`, `PK`, otherwise loader sniff). On a
  successful load it asserts a known format, a 4/8-byte pointer width, section
  views inside the input and segments with an extent. A zero-fill segment
  legitimately carries no bytes.
- `debug`, `pdb` and the JSON/XML branch of `protocol` assert **atomic
  publication**: a rejected document must leave the caller-owned report or list
  untouched.
- `pdb` and `archive` dispatch on their first byte where two readers share a
  target; the byte is part of the corpus entry.
- `archive` asserts that a successful extraction publishes exactly the declared
  length and that `find()` agrees with the directory entry. `open()` may accept a
  directory entry whose compressed extent only proves at extraction time.
- `project` asserts that a rejected file publishes nothing and leaves the bytes
  untouched, and that every accepted annotation survives an edit/write/reopen
  round trip.
- `stateful` asserts that a rejected command changes neither state nor file, that
  each accepted state is durable, that undoing to empty reaches the empty
  project, and that redo reproduces the pre-unwind state on disk too. Depth, not
  command count, decides the unwind: a successful no-op edit pushes nothing.
- `protocol` runs a fixed bounded operation sequence after a successful connect
  and asserts a disconnected client rejects every operation.

## Seeds

Seeds are committed so a campaign needs no toolchain, and generated so a reviewer
can read why each byte is there:

```sh
python3 app/hosttest/fuzz/make_seeds.py
```

Output is byte-for-byte deterministic and the generator prunes anything a
campaign left behind. Campaign growth goes to `build/<dir>/fuzz-corpus/<target>`
instead, so the tree keeps 22 readable seeds and a later campaign can resume from
what an earlier one found.

`regression/<target>/*.bin` holds inputs that must keep replaying. The set
currently contains the two inputs from the first smoke campaign; both tripped a
harness invariant that was too strong, not a product defect. A finding adds an
entry here and a case to `wiring_test.py` or the owning CTest suite.

Writing the targets turned up five harness defects and no product defect: four
over-strict checks (DWARF counters, zero-fill segments, `open()`-level compressed
extents, undo depth) and one real use-after-free in the protocol target, which
read its transport after the client had destroyed it. That last one is the reason
the transport state now lives outside the transport object.

## Running

```sh
cmake -S app/hosttest -B build/fuzz -DMINT_HOST_FUZZ_PARSERS=ON
cmake --build build/fuzz --target mint_container_fuzz mint_debug_fuzz mint_pdb_fuzz \
    mint_archive_fuzz mint_project_fuzz mint_protocol_fuzz mint_stateful_fuzz

python3 app/hosttest/fuzz/driver.py list                              # declared limits
python3 app/hosttest/fuzz/driver.py smoke  --build build/fuzz         # short pass
python3 app/hosttest/fuzz/driver.py campaign --build build/fuzz --target archive --seconds 3600
python3 app/hosttest/fuzz/driver.py minimize --build build/fuzz --target archive <artifact>
python3 app/hosttest/fuzz/driver.py regress --build build/fuzz
```

`campaign` writes artefacts under `build/fuzz/fuzz-artifacts/<stamp>-<target>/`.
The CTest entries `fuzz_wiring`, `fuzz_smoke` and `fuzz_regressions` run only in
a fuzz build:

```sh
ctest --test-dir build/fuzz -R '^fuzz_' --output-on-failure
```

## Triage

A crash is unconfirmed until it reproduces on a clean build of the same revision.

1. Reproduce: run the target on the artifact with the same `-seed` and limits.
2. Classify. Harness, if the failing check names the target's own invariant (or
   the report is a use-after-free of a pointer the target kept across an owning
   call). Product, if the report is inside `app/src/main/cpp` and the input is
   within the documented bounds.
3. Minimize: `driver.py minimize`. A product defect is only worth a reproducer
   once minimized.
4. Commit the minimized input under `regression/<target>/` and give it a test:
   the replay entry, plus a semantic case in the owning suite that states the
   fixed behaviour rather than the absence of a crash.
5. Fix the product defect in the same change, then re-run `regress` and the
   owning suite. Leave the input in place permanently.

A harness invariant is never loosened to go green without recording why in the
target source.

## Toolchain notes

Two settings are necessities here, not tuning:

- `-O1`. The default Apple linker mis-reports sanitizer-handler relocations from
  `-fsanitize=undefined` at `-O0` as `invalid r_symbolnum`.
- `-fuse-ld=lld` when `ld64.lld` is installed. The same linker rejects the large
  stateful links, and `-ld_classic` asserts on them. CMake detects the program and
  falls back to the system linker when it is absent.

Recorded with Homebrew LLVM 23.1.7 and `ld64.lld`; the QA-10 host build uses the
same Clang.

## RC campaign condition

The acceptance minimum is 24 CPU-hours of coverage-guided fuzzing **per surface
group** after the last substantive change, plus a separate stateful run. The
hours are a floor, not a proof: plateau coverage and uncovered surfaces are
analyzed separately and stated in the release report.

The numbers below are a smoke pass that proves wiring, feedback and seed quality.
They are not the campaign.

| Run | Wall time | Result |
| --- | --- | --- |
| SEC-02 smoke, 2026-12-14, seven targets, declared limits | 8 min 51 s total (531 s fuzzing) | 0 crashes, 0 timeouts, 0 sanitizer reports |
| SEC-02 smoke repeat, 2026-12-22, seven targets in parallel, declared limits | 97 s (556 s fuzzing) | 0 crashes, 0 timeouts, 0 sanitizer reports |

The report of the 2026-12-14 run lived in the ignored build directory and was lost. The repeat is kept in
[`quality/roadmap/evidence/SEC-02/fuzz-smoke.json`](../../quality/roadmap/evidence/SEC-02/fuzz-smoke.json).

Coverage reached by the 2026-12-14 pass, and the corpus each target grew in the build
directory:

| Target | `cov` | `ft` | Corpus units |
| --- | --- | --- | --- |
| `container` | 2665 | 6062 | 541 |
| `debug` | 2338 | 6868 | 583 |
| `pdb` | 918 | 1655 | 119 |
| `archive` | 729 | 1435 | 92 |
| `project` | 2610 | 5945 | 151 |
| `protocol` | 3948 | 10519 | 1203 |
| `stateful` | 3567 | 16153 | 587 |

### Still owed

- The 24 CPU-hour campaign per surface group and the separate stateful run, on
  the release candidate revision.
- A plateau/coverage review per target with the uncovered paths named.
- PDB verification against a real PE GUID without the `allowUnverified` escape,
  and a protocol target that drives a real stub rather than a canned stream.
- The Lua, native-plugin and export surfaces are out of scope here; they belong
  to SEC-04, SEC-06 and SEC-07.
