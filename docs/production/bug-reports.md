# Bug reports and the safe diagnostic bundle

Scope: how a user reports a Mint defect, what reaches the tracker, and what a
security report must avoid. Tool: [`tools/mint_diagnostic.py`](../../tools/mint_diagnostic.py).
User-facing restatement: [docs/user/known-issues.md](../user/known-issues.md#reporting-a-problem)
(that page is the short version and is not edited from here). Trust boundaries
behind the bundle: [security-model.md](security-model.md). Which container/ISA the
reported combination even claims: [support-matrix.json](support-matrix.json).

The requirement is narrow and concrete: **a report must be completable without
sending the analysed binary.** A private `.so` is often the reason a report is
delayed or never filed. Mint therefore accepts a bundle that identifies the
environment instead of the content — the binary appears only as a name, a size
and a SHA-256.

## 1. Two channels

| Report kind | Channel | Attach |
| --- | --- | --- |
| Ordinary defect: wrong pseudo-C, missing instruction, UI, crash, slow reopen, export problem | public tracker `github.com/MrmaderatorYT/Mint` (issue) | the bundle directory, zipped |
| Security-relevant: malformed input that breaks memory safety, a parser or archive path, a debugger response trusted too far, plugin isolation escape, a private file read outside the grant | private e-mail with subject `[security] Mint <version> — <one-line summary>` to `cybercraftstudiopro@gmail.com`, **not** a public issue | the same bundle, zipped |

`cybercraftstudiopro@gmail.com` is the address the app already uses for feedback
([`WorkspaceActivity.FEEDBACK_EMAIL`](../../app/src/main/java/com/ccs/mint/ui/WorkspaceActivity.java)),
so a reporter does not have to learn a second address. Its subject prefix is what
keeps security reports out of the public tracker; the bundle format is identical
for both channels, so nothing has to be recollected when the classification
changes.

Public issues may quote device facts, version and engine identity. They must not
quote anything the bundle itself excludes (section 5).

## 2. What the reporter does

```sh
python3 tools/mint_diagnostic.py trim --log mint-log.txt --cap 65536   # bound the log first
python3 tools/mint_diagnostic.py collect \
  --output quality/diagnostics/<YYYYMMDD>-<short-slug> \
  --log mint-log.txt \
  --input path/to/suspect-file.so \
  --device model=Pixel-7a --device sdk=34 \
  --settings workspace-settings.json \
  --notes analyst-notes.md
```

1. Reproduce, then copy the failing window out of the Log pane or
   `adb logcat -s MintCore` into a file. `trim` drops the oldest bytes until the file
   fits `--cap` (default 65 536) and says how much it removed; `collect` keeps only the
   last `--window` lines (default 200) *and* the last `--max-bytes` bytes (default
   65 536). Everything cut is counted, never silent.
2. Run `collect`. **The default bundle is structural only.** Each flag below is a
   separate, visible choice and the help text states what it lets leave the machine:
   `--input` name/size/digest only, `--device` a typed fact, `--settings` scalar
   settings, `--environment` the allowlisted variables, `--env NAME` one variable,
   `--notes` your notes text, `--dirty-sample` up to 20 changed file names. A bundle
   without any of them is still valid but weaker. Allowed `--device` keys are listed
   by `--help` and rejected when misspelled, so a fact cannot vanish under a typo.
3. Read the generated `bundle.md`. It is the report itself, already filled except for the
   *Narrative* block, and it repeats the flags that were given under *What was opted
   in*. Replace `<abs>`/`<repo>` markers only if the reader needs them.
4. Attach the directory, or only `bundle.md` plus the artifacts you opted into
   (`log-window.txt`, `notes.md`). `export-manifest.json` lists every field with its
   class, so a reviewer can see what was and was not meant to be there.
5. Fill Expected / Observed / Steps / Address.

A bundle is written only inside the checkout (`--root`, default this repository): an
`--output` outside it, or a non-empty target without `--force`, is refused instead of
written. Files are written through a temporary name and renamed, so an interrupted run
leaves no half bundle. Exit codes: `0` written, `2` usage or unreadable input, `3`
refused destination.

The field classification behind this (always / opt-in / never) and the opt-in contract
are in [security-model.md](security-model.md#diagnostic-export-field-classification-and-opt-in-contract).

## 3. Report template

`bundle.md` is generated, so the template is a by-product rather than a form someone can
skip half of. Every roadmap §15 item has a home:

| §15 item | Bundle field |
| --- | --- |
| current reproducible problem | log window, failing address, *Narrative* |
| support limit and fallback | `input.container`, settings, app version |
| dependencies / budgets | toolchain versions, host facts, device facts |
| semantic positive and negative tests | reproduction steps reference the scenario |
| entry point (UI, headless, JNI) | *Narrative*, log, environment |
| exact revision and limits | `revision`, `engine.sha256`, `never_included` |

## 4. What the bundle contains

An allowlist. Nothing is scraped from arbitrary files, so a new file in the tree cannot
start leaking by itself. The **Class** column is the consent rule: `always` is the
structural minimum, `opt-in:<flag>` appears only when that flag was given, and each of
those writes its own artifact where the field carries text. The full classification,
including the `never` class, is in
[security-model.md](security-model.md#diagnostic-export-field-classification-and-opt-in-contract)
and in the bundle's own `export-manifest.json`.

| Field | Class | Source | Why it is there |
| --- | --- | --- | --- |
| `revision.revision`, `.branch`, `.dirty_files` | always | `git rev-parse`, `git status --porcelain` | tells a fixed defect from an unbuilt tree |
| `revision.dirty_sample` | `--dirty-sample` | the same status, first 20 names | which files are changed, when that matters |
| `app.version_name`, `.version_code`, `.application_id` | always | `app/build.gradle` | the reported build, without needing the APK |
| `engine.sha256` | always | `mint_quality.engine_identity()` (section 6) | separates one analysis engine from another |
| `engine.built`, `engine.built_header` | always | generated `mint_analysis_engine_id.h` when a build tree exists | shows a build that predates its sources |
| `host.system`, `.release`, `.machine`, `.python`, `.cpu_count`, `.cwd` | always | `platform`, `os`, `Path.cwd()` | host-side triage |
| `device.*` | `--device` | `--device KEY=VALUE` | model, API level, ABI, install source |
| `toolchains.*` | always | `mint_quality.tool_version()` over a fixed list | a sanitizer finding is only reproducible with the compiler that produced it |
| `input.name`, `.bytes`, `.sha256`, `.container` | `--input` | name, size, digest, 16-byte magic only | identifies the input without its bytes |
| `settings` | `--settings` | `--settings` JSON, scalars and nested objects only | shows the options in effect |
| `environment` | `--environment` / `--env` | allowlisted or named variables only | sanitizer options, corpus and device switches |
| `log.*`, `log-window.txt` | `--log` | derived from the log, redacted, capped | how much context was cut and redacted, and the failing window |
| `notes.*`, `notes.md` | `--notes` | your notes text, redacted, capped at 16 KiB | what you saw, without a second document to write |

The environment allowlist is `ASAN_OPTIONS`, `UBSAN_OPTIONS`, `LSAN_OPTIONS`,
`TSAN_OPTIONS`, the `MINT_*` harness switches, `ANDROID_SERIAL`, `ANDROID_HOME`,
`ANDROID_SDK_ROOT`, `ANDROID_NDK_HOME`, `JAVA_HOME`, `CC`, `CXX` and
`CMAKE_GENERATOR`. Tool paths are recorded as `<path>` only, because a toolchain
location usually names the user's home directory.

## 5. What is never included

- the analysed file's bytes — the digest identifies them, and the reporter can regenerate
  the bundle from a different copy;
- project contents: Program files, `.analysis` caches, archives, annotations, comments;
- the user's notes, unless `--notes` was given (then only in the separate `notes.md`);
- absolute paths outside the markers below;
- environment variables, unless `--environment` or `--env` named them;
- tokens and e-mail addresses found in the log, notes or settings.

Redaction runs on the log window, on the notes and on string values before anything is
written:

| Input form | Rewritten to |
| --- | --- |
| `<inside the checkout>` | `<repo>/…` |
| `<inside the home directory>` | `<home>/…` |
| `<inside the system temp directory>` | `<tmp>/…` |
| any other absolute path | `<abs>/<last component>` |
| `Bearer <secret>`, `sk-…`, `ghp_…`, `xoxb-…` | `<token>` |
| `someone@example.com` | `<email>` |

`<repo>`, `<home>` and `<tmp>` paths are parked while the rule runs, so they are not
shortened a second time, and a public URL keeps its shape — `https://github.com/...`
already names a public host. A path outside the root loses its directory chain but keeps
its file name, which is normally what a triager needs (`.so`, `.apk`, `.pdb`) while the
customer or project name disappears. `bundle.json` lists the applied rules in
`redaction_rules` — itself written in markers, `<repo>`, `<home>`, `<tmp>` — and counts
them per kind in `log.redactions`, so a reader can see the step happened. The rule list
never repeats the machine's home directory.

Redaction is textual, not semantic. A token that no rule recognises (a bespoke licence
key, a host name without a path) survives. It is a floor, not a guarantee, and the
reporter is told to skim `bundle.md` before sending.

## 6. Engine identity

`engine.sha256` is computed by `mint_quality.engine_identity()` itself, imported by path
from [`tools/mint_quality.py`](../../tools/mint_quality.py): SHA-256 over the sorted
`app/src/main/cpp/mint` sources (`.cpp`, `.h`) and the vendored
`app/third_party/capstone` files, salted with the same context string the build uses.

This tool deliberately does not re-implement it. A second copy would drift the moment a
glob or the salt changes, and a bundle whose identity disagrees with the quality report
of the same tree is worse than no identity. Two checks keep them together:

- `test_engine_identity_matches_the_quality_tool` requires the imported recipe and the
  bundle value to be the same digest;
- `test_recipe_string_matches_the_quality_source` requires the recipe text written into
  the bundle to exist verbatim in `mint_quality.py`.

`NativeCore.engineInfo()` in
[`app/src/main/java/com/ccs/mint/core/NativeCore.java`](../../app/src/main/java/com/ccs/mint/core/NativeCore.java)
emits `mintcore/1 capstone/<ver> arm64:yes x86:yes` and logs it at info level, which
answers the neighbouring question "which decoders were compiled in". It is called by the
host/JNI probes; the Android workspace does not call it yet, so on a phone the digest in
the bundle is the only engine identity and the decoder line appears only when the reporter
ran a probe. Wiring the call into the workspace About screen is a follow-up outside this
task, recorded in section 9.

## 7. Security reports: private path

1. **Report.** E-mail with subject `[security] …` and the bundle. Do not open a public
   issue first. If the reporter already filed publicly, they are asked to open the
   private mail anyway and the public issue is annotated without details.
2. **Acknowledge within two business days.** The reply states the version and engine
   identity being investigated and whether the report is accepted as security-relevant.
   A rejection explains why it is an ordinary defect and moves the thread to the tracker.
3. **Triage within five business days.** Classify with the roadmap priorities: any
   memory-safety, silent wrong analysis or lost-work path is P0; an unqualified parser
   path is P1. The classification is recorded in
   [`docs/production/known-issues.md`](known-issues.md) as a `BLK` entry under a
   neutral description, without the reproduction bytes.
4. **Fix and verify** with a regression on the exact reported revision, as any other
   defect. The register entry names the test.
5. **Disclose.** Publish a summary issue (or a note in the release report) after the
   fixed build is public. Disclosure before the fix only happens when the reporter
   agrees.
6. **Additional data on request only.** A PDB, the original binary, a disassembly
   excerpt or a project archive is asked for separately and per item, with the reason.
   The reporter may refuse any of them; the report then stays at bundle depth.

A security mailbox with its own key and a GitHub private vulnerability advisory are not
configured in this tree. Until they are, the private channel is the shared feedback
mailbox plus the subject prefix, and the security model's diagnostic-exports row applies
to additional data.

## 8. Verification

```sh
python3 -m unittest tools.tests.test_mint_diagnostic
python3 tools/mint_diagnostic.py collect --output quality/diagnostics/<name>
python3 tools/mint_diagnostic.py collect --help
```

The suite holds a default export to a scan — no absolute path, no credential shape, none
of the input's bytes — and repeats the scan with every opt-in on
(`assert_structural`). `SEC-07-diagnostic-export.md` under `quality/roadmap/evidence/`
records the same commands and the mutation checks that show each assertion bites.

A sample bundle collected from this tree is committed at
[`quality/diagnostics/20261214-sec07-sample/bundle.md`](../../quality/diagnostics/20261214-sec07-sample/bundle.md)
with its `bundle.json`, `export-manifest.json` and `log-window.txt`. It came from the
section 2 command with `--window 40`, a ten-line representative `MintCore` log carrying a
private `/opt/...` sample path, a token and an e-mail, a settings file with a private
directory, six `--device` facts and `--input app/src/main/assets/libmintdemo.so`. It is
evidence that the template is completable from the bundle alone and that the markers
survive a realistic log, not a defect record. The older
`20261214-rel08-sample/` keeps the schema 1 layout from before the opt-in split.

## 9. Limits

- Device facts are typed, not read from `adb`. A wrong `model=` produces a wrong bundle;
  the serial is recorded but not verified against the attached device.
- The digest identifies the input; it does not prove the reporter's copy is the failing
  one. An input rebuilt from the same sources still hashes the same, which is intended.
- The decoder line `mintcore/1 capstone/…` is emitted by `engineInfo()`, which the
  Android UI does not call yet. A phone log therefore carries no decoder cross-check
  until that call is wired up; the source digest is unaffected.
- Settings must be supplied. There is no in-app settings export, so a report without
  `--settings` says nothing about listings width, theme or debugger defaults.
- Redaction is textual (section 5). It is a floor: a bespoke licence key or a bare host
  name with no path survives, which is why the reporter is asked to skim `bundle.md`.
- The log window is bounded at both ends — `--window` lines and `--max-bytes` bytes, the
  newest kept — and `trim` caps a file. Whole lines are kept while they fit; a single
  pathological line longer than the cap is cut mid-line.
- The in-memory Log pane is bounded in the app (`LogRing`, 64 KiB, oldest whole lines
  dropped and counted, covered by `LogRingTest` on the host). The pane cap is not a disk
  rotation: the app still writes no log file, so the file bounds apply only once a log is
  copied out of the pane.
- The app writes no log file and the in-memory Log pane is unbounded, so the file bounds
  apply only after a log is copied out of the pane. Bounding the pane itself is not part
  of this tool.
- There is no in-app "support export" action either: the bundle is collected by the host
  CLI against a checkout, not from the device.
- The bundle is not signed and has no schema migration: `schema_version` is `2` and a
  consumer must reject an unknown value rather than guess. `1` is the pre-consent layout
  and has no `opt_ins` or manifest.
- The bundle records the container label only (`elf`, `pe`, …), not the ISA/mode cell the
  [matrix](support-matrix.json) keys on. A triager still has to place the report in the
  matrix by hand; the bundle cannot say whether that cell is `production`.
- Retention follows the repository, not a policy: a bundle committed under
  `quality/diagnostics/` stays until someone removes it.
