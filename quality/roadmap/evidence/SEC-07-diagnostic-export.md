# SEC-07 · diagnostic/support export carries no private content by default

Owner `roadmap_b_sec_07`, 2026-12-14. Scope: the support export
[`tools/mint_diagnostic.py`](../../../tools/mint_diagnostic.py), the Log pane bound, the field
classification in [security-model.md](../../../docs/production/security-model.md#diagnostic-export-field-classification-and-opt-in-contract)
and the reporter process in [bug-reports.md](../../../docs/production/bug-reports.md). Host-only:
no device, no analysed vendor binary.

## What composed the export before this task

Facts read first, so the change stays inside the task:

| Ground | Role today |
| --- | --- |
| `tools/mint_diagnostic.py` | the only export implementation; allowlist + textual redaction |
| `tools/tests/test_mint_diagnostic.py` | 16 tests, all host-side |
| `quality/diagnostics/` | committed sample bundles, `20261214-rel08-sample/` |
| `MintSession.warnings()` / status text | writes into the Log pane, not into the export |
| `WorkspaceActivity.appendLog` | in-memory pane, unbounded, no file |
| Android "support export" action | **does not exist**; nothing on the device composes the export |
| `known-issues.md` | BLK-01…07 and the CORE-01 export/automation cancellation gap; no overlap with the fields here |
| `support-matrix.json` | container/ISA cells; the export records only the container label (`input.container`) |

So the export composed structural facts plus, silently, whatever the flags were pointed at, and the
environment was read without being asked for. Notes had no path into a bundle at all, and the log
window was bounded by lines only while the pane behind it grew without a cap.

## Change

- Default export is structural only. `FIELDS` classifies every field `always` / `opt-in:<flag>` /
  `never`; `export-manifest.json` is written into every bundle with that classification, the
  `given` state of each opt-in and the artifact list. `docs/production/security-model.md` mirrors it
  and `test_documentation_classifies_every_field` compares the two.
- Environment moved behind `--environment` (allowlist) and `--env NAME` (one variable).
  `dirty_sample` moved behind `--dirty-sample`.
- `--notes FILE` is new: opt-in, redacted, capped at 16 KiB, written to its own `notes.md` and
  recorded as `null` when absent.
- `bundle.md` gained *What was opted in* (given flags and what each one lets leave) and titles the
  absent groups `(not asked for: …)`. `collect --help` prefixes each opt-in with `opt-in:` and states
  what leaves the machine.
- Log size is bounded twice: `--max-bytes` (default 65 536, newest bytes kept on a line boundary,
  bytes recorded as `log.dropped_bytes`), and a new `trim` subcommand that caps a local log file in
  place, oldest whole lines dropped, marker line with the amount, atomic replace.
- Android Log pane: new `LogRing` (64 KiB, oldest whole lines dropped and counted), wired into
  `appendLog`, with `LogRingTest` (JVM, host).
- Schema version 2. A `1` bundle has no `opt_ins` and no manifest; consumers must reject unknown
  versions.

## Commands and real output

```sh
$ python3 -m unittest tools.tests.test_mint_diagnostic
...........................
----------------------------------------------------------------------
Ran 27 tests in 29.684s

OK
```

```sh
$ ./gradlew :app:testDebugUnitTest
BUILD SUCCESSFUL in 3s
# results parsed from app/build/test-results/testDebugUnitTest/*.xml
# suites 11 tests 95 failures 0
```

Reviewer-rerunnable scan of the committed sample bundle (empty output = no hit):

```sh
$ grep -RnE '/Users/|/opt/|/private/|/Volumes/' quality/diagnostics/20261214-sec07-sample/
$ grep -RnE 'ghp_[A-Za-z0-9]{12}|Bearer [A-Za-z0-9]|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2}' \
    quality/diagnostics/20261214-sec07-sample/
$ python3 -c "import pathlib; print([str(p) for p in pathlib.Path('quality/diagnostics/20261214-sec07-sample').iterdir() if b'\x7fELF' in p.read_bytes()])"
[]
```

The sample's log carried `Bearer abcdef0123456789abcdef`, `dana.private@example.com` and two
`/opt/acme-rnd/private-samples/...` paths; `bundle.md` shows `<token>`, `<email>` and
`<abs>/libvendor.so`, and reports `3 path and 2 token redaction(s)` applied.

Trim on a 288 000-byte log:

```sh
$ python3 tools/mint_diagnostic.py trim --log /tmp/sec07-trim/local.log --cap 8192
trimmed 279864 byte(s): 288000 -> 8201 byte(s), cap 8192
$ head -1 /tmp/sec07-trim/local.log
[mint_diagnostic] trimmed 279864 older byte(s), cap 8192 byte(s)
$ tail -1 /tmp/sec07-trim/local.log
line 04000 zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz
```

## Mutation checks

Each mutation was applied to the tool, the named test run, then the file restored
(`diff -q` against a backup prints nothing).

| Mutation | Test | Observed |
| --- | --- | --- |
| drop the absolute-path shortening (`ABSOLUTE_PATH.subn` removed) | `test_deep_private_path_does_not_survive_an_opted_in_bundle` | `'/Users/' unexpectedly found in 'open /Users/dana.private/...' : log-window.txt still names the home directory` |
| environment always on (ignore the flags) | `test_default_export_is_structural_only` | `{'ASAN_OPTIONS': 'halt_on_error=1'} != {}` |
| ignore `--max-bytes` (10**9) | `test_log_window_respects_the_byte_cap` | `16399 not less than or equal to 500` |
| write `notes.md` unconditionally | `test_default_export_is_structural_only` | `Lists differ: [..., 'notes.md'] != ['bundle.json', 'bundle.md', 'export-manifest.json']` |
| remove the credential rules | `test_tokens_and_mail_addresses_are_redacted`, `test_notes_need_the_flag_and_are_redacted` | `'abcdef1234567890' unexpectedly found in ...` and `0 != 1` |
| make `trim` a no-op | `test_trim_caps_a_local_log_and_keeps_the_newest` | `208000 not less than or equal to 4156` |
| make `LogRing` unbounded (`while (… && false)`) | `LogRingTest` | `cap held` and `expected:<16> but was:<104>` (2 of 7 failed) |

## Coverage map

| Requirement | Test |
| --- | --- |
| default export structural, all opt-ins off, manifest says so | `test_default_export_is_structural_only` |
| no byte blob, no absolute path, no secret in any default artifact | `assert_structural`, used by the default, environment and deep-path tests |
| deep `/Users/...` path does not survive | `test_deep_private_path_does_not_survive_an_opted_in_bundle`, `test_path_outside_the_root_is_redacted` |
| token-looking note | `test_notes_need_the_flag_and_are_redacted`, `test_tokens_and_mail_addresses_are_redacted` |
| each opt-in off/on, artifact separate | `test_notes_need_the_flag_and_are_redacted`, `test_environment_is_off_by_default_and_named_explicitly`, `test_dirty_sample_needs_its_flag`, `test_input_bytes_are_not_copied` |
| help says what leaves the machine | `test_help_names_what_leaves_the_machine` |
| log past the cap: window and file | `test_log_window_respects_the_byte_cap`, `test_trim_caps_a_local_log_and_keeps_the_newest` |
| pane bounded, newest kept | `LogRingTest.dropsTheOldestWholeLinesPastTheCap`, `…oneOversizedEntryKeepsItsTailAndStops` |
| doc and code cannot drift | `test_documentation_classifies_every_field` |

## Limits

- Host half only. `LogRingTest` is JVM; no instrumentation run and no device journey, so the pane
  cap is not proven on an Android runtime. There is no in-app "support export" action to exercise.
- The app writes no log file, so the on-disk bounds apply to a log the reporter copies out. No
  rotation policy, retention or pruning exists.
- Redaction is textual. A bespoke licence key, or a host name without a path, survives; the reporter
  is asked to skim `bundle.md`. `trim` does not redact, only bounds.
- A single line longer than `--max-bytes` is cut mid-line (whole lines are kept while they fit).
  `trim` may exceed `--cap` by the marker line (about 60 bytes) and prints the final size.
- Schema 2 has no migration: a `1` bundle has no `opt_ins`/manifest and a consumer must reject an
  unknown version instead of guessing.
- `engineInfo()` is still not called by the workspace, so a phone bundle has no decoder line
  (unchanged from REL-08).
