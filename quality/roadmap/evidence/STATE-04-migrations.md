# STATE-04 · Program overlay migrations

Status: implemented on the working tree, host suite green. No device run.

## Supported version inventory

Every version literal this build can read or write, taken from the source, not
from memory:

| Literal | Where | What it is |
| --- | --- | --- |
| `MINTPR01` … `MINTPR04` | `app/src/main/cpp/mint/analysis/program_format.cpp` | Program overlay header, two-digit revision |
| `MINTPR04` | `app/src/main/cpp/mint/analysis/program.cpp` (`save`) | the only header this build writes |
| `MINT_TYPES 1` … `3` | `app/src/main/cpp/mint/types/data_type_manager.cpp` | type-library text; `serialize` still emits 1 for a plain library, `deserialize`/`mergeLibrary` read 1–3 |
| `MINTSIG 1` | `app/src/main/cpp/mint/types/signature_library.cpp` | signature library |
| `MINTVT01`, integer version 1 | `app/src/main/cpp/mint/version/version_tracking.cpp` | version-tracking binary; reads `version != 1` as an error |
| `MINT_DEBUG 1` | `app/src/main/cpp/mint/external_debug_session.cpp` | external debug binding |
| `MINT_PROJECT 1` | `app/src/main/java/com/ccs/mint/ui/ProjectArchive.java` | archive manifest |

Decision for this task: the **overlay** chain is `MINTPR01 → MINTPR02 → MINTPR03 →
MINTPR04`, one function per pair in `program_format.cpp`. Older revisions are
migrated; an unknown newer one is rejected. `MINT_TYPES` keeps its own already
tested 1–3 reader (`app/hosttest/types_main.cpp`), `MINTSIG`/`MINTVT01`/`MINT_DEBUG`/
`MINT_PROJECT` have a single revision each and are covered by the payload
fixtures below rather than by a chain.

### What actually differs between revisions

`git log` over `app/src/main/cpp/mint/analysis/program.cpp` (`dd2b8b1` 0.3 through
`HEAD`) shows the record grammar unchanged: `address` (u64), `kindSize` (u32),
`valueSize` (u32), kind, value. The only recorded difference is the accepted
value length — 64 KiB for `01`/`02`, 1 MiB from `03` — which is exactly the
`valueSize>65536` branch the old reader carried. The chain therefore enforces
that bound per revision and nothing else at `02→03`, plus a terminal grammar
check (`03→04` also runs the shared check, so it is not a no-op).

**Limit.** No checked-in artifact produced by a build that *wrote* `01`–`03`
survives: 0.3 (`dd2b8b1`) and every later tag already write `MINTPR04` and only
read the older ones. The `01`–`03` fixtures are therefore re-derived from the
accepted grammar plus the recorded per-revision bound; they are faithful to the
reader contract, not historical bytes.

## Newer revisions

The format has **no forward-compatible marker**: the revision is the magic
itself, so a newer file cannot be probed for a known prefix. A newer header is
rejected (`kBadFormat`, message names the header and `MINTPR04`) and the file is
left byte-identical. Asserted for `MINTPR05`, `MINTPR09` and `MINTPR99` with a
SHA-256 before/after.

## Publication rule

* A current overlay is read without any write (`program_migration`:
  `currentRoundTrip`, no save attempt under a failing `write` hook).
* An older overlay is migrated in memory and published **on open**, bound or not
  (`migrateCase`, `unboundLegacyMigrates`). Previously an unbound older overlay
  waited for a later edit.
* A failed migration (write, temporary sync, publish rename) leaves the original
  bytes, the old header and an unadopted session (`failedMigrationLeavesOriginal`).
* `rollbackImport`'s recovery read passes `persistUpgrade=false`
  (`decodeOnlyKeepsRevision`): recovery must not gain a second failure mode on
  the path that is already recovering from a failure. The next ordinary open
  migrates the same file.
* A second open of a migrated overlay writes nothing and keeps every byte
  (`migrateCase`, inside the loop).

## Fixtures

`app/hosttest/program_migration_main.cpp`, one project directory per case:

* families: explicit **raw** mapping (`openRawPath`, base/entry in the identity)
  and **fat Mach-O with an explicitly selected non-first arm64 slice**
  (`openMachOPath`);
* payload classes in every fixture: `patch`, `type-library` (+ typed `data`
  using it), `name`, `comment`, `bookmark`, `function` seed, `locals` binding,
  `prototype`, the `source` binding carrying format/arch/entry/base, and — for the
  raw family with the corpus object — an `program.mint.debug` binding plus its
  content-addressed sidecar;
* assertions per case: the header is rewritten to `MINTPR04`, the parsed record
  map is **byte-identical** to the pre-migration map, every payload is readable
  through the API, the patch is applied to the image, the identity is the same
  file/slice, analysis equals an independent clean analysis of the same source
  (`discardDerivedCache` + full analysis vs. a second session over a copy), and a
  new edit / undo / redo still lands.

## Commands and results

```
$ cmake . && make mint_program_migration_test mint_program_recovery_test mint_program_platform_test mint_program_cache_test
[100%] Built target mint_program_migration_test …
$ ./build/hosttest/mint_program_migration_test
Program migration: supported MINTPR01..MINTPR04
  revision MINTPR01 / raw   -> MINTPR01>MINTPR02>MINTPR03>MINTPR04, payloads 10, sha256 9eed05e8… → 67ad9581…
  revision MINTPR01 / mach-o-> MINTPR01>MINTPR02>MINTPR03>MINTPR04, payloads 10, sha256 254d28fc… → 864dddfe…
  revision MINTPR02 / raw   -> MINTPR02>MINTPR03>MINTPR04, …
  revision MINTPR03 / raw   -> MINTPR03>MINTPR04, …
  revision MINTPR04 / raw   -> MINTPR04, …
Program migration passed: 1458 checks over MINTPR01..MINTPR04

$ ./build/hosttest/mint_program_migration_test build/hosttest/corpus/debug-loader/external.debug
Program migration passed: 1495 checks over MINTPR01..MINTPR04

$ ctest --test-dir build/hosttest -R 'program_(migration|recovery|platform|cache)' --output-on-failure
100% tests passed out of 5
```

`program_migration` and `program_migration_debug` are registered CTest entries
(label `prod003`, the same label set `program_recovery` uses, 120 s timeout). The
`_debug` variant passes the corpus `--only-keep-debug` sidecar so the debug-binding
payload class is real; `program_migration` alone runs without a corpus.

## Mutation check — the suite fails when a step is dropped

Each step was replaced by `return Status::success()` in
`app/src/main/cpp/mint/analysis/program_format.cpp`, rebuilt, run, restored.

| Broken step | Result |
| --- | --- |
| `step01to02` | `Program migration: the bound rejection names its revision: MINTPR02: record value exceeds the 65536-byte limit` — a value only `03` allows was accepted in a `MINTPR01` file because revision 01 no longer rejected it (`program_migration_main.cpp:530`). |
| `step02to03` | `Program migration: a 64 KiB+ value is illegal in MINTPR02` — the 70 KiB `type-library` was accepted at revision `02` (`program_migration_main.cpp:528`). |
| `step03to04` | `Program migration: the grammar rejection names MINTPR03: MINTPR04: invalid prototype` — the malformed record was re-blamed on the target revision instead of the one that carried the file (`program_migration_main.cpp:565`). |

Restoring the file and rebuilding returns `1495 checks` green.

## Files

* `app/src/main/cpp/mint/analysis/program_format.{h,cpp}` — revision table, per-revision check, chain.
* `app/src/main/cpp/mint/analysis/program.{h,cpp}` — header parse via the table, newer rejection, chain before validation, publish-on-open, `persistUpgrade`, `formatVersion()`/`migrationPath()`.
* `app/src/main/cpp/mint/program_session.cpp` — `rollbackImport` decodes without publishing.
* `app/hosttest/program_migration_main.cpp`, `app/hosttest/CMakeLists.txt` — suite and registration.
* `app/hosttest/program_recovery_main.cpp` — one-word `const auto after` fix that unblocked the existing suite (STATE-09 overlap).
* `docs/production/migration-policy.md` — chain, bound, on-open rule, newer decision.

## Limits

* `01`–`03` fixtures are re-derived, not historical (see above).
* No device upgrade run; J08 and the `0.3 → current` channel stay open in
  `docs/production/known-issues.md` (`STATE-04 / REL-04`).
* `MINT_TYPES` revisions 2–3 are read but this build only writes 1 or 3; a library
  that is legal at 2 but not at 1 has no fixture of its own beyond
  `app/hosttest/types_main.cpp`.
* Migration is host-verified only under the program-save hooks; the Android
  filesystem behaviours (rename/fsync on the app data mount) are covered by the
  recovery suite and still need the device journey.
