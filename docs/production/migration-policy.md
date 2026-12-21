# Program compatibility and migration

Mint reads Program overlays with headers `MINTPR01` through `MINTPR04`. A successful write uses `MINTPR04`.

## Revision chain

The record layout never changed: an address, a kind, a value length and the value. The only difference between revisions is the accepted value length — 64 KiB in `MINTPR01` and `MINTPR02`, 1 MiB from `MINTPR03`, where type libraries, local-binding tables and signature libraries started carrying whole-unit payloads. Migration states that bound once per revision:

```
MINTPR01 → MINTPR02 → MINTPR03 → MINTPR04
```

`app/src/main/cpp/mint/analysis/program_format.cpp` holds the table and one check per pair. Opening a file walks the pairs from its own revision, and every step validates the records against the revision that carried the file, so a value can never be smuggled in under an older header and come out plausible. The walk is recorded (`Program::migrationPath()`) and asserted by the suite, so a dropped or reordered step shows up instead of passing quietly.

Migration is idempotent: opening an already-migrated file changes no byte and performs no write.

## When the upgrade is published

An older overlay is migrated in memory and written on open, whether or not it already carries a source binding. A current overlay is read without any write, so it can be reopened when storage cannot take an authoritative replacement. Publication uses the ordinary `mkstemp` + `fsync` + `rename` transaction: a failure at any point leaves the original file, its header and the workspace exactly as they were, and the opened session is not adopted.

The one exception is the recovery path. `rollbackImport` restores a Program that something just failed on, so it decodes with `persistUpgrade=false` and does not publish; the next ordinary open migrates the same file. Recovery must not gain a second failure mode on the path that is already recovering.

## Refused revisions

The format has no forward-compatible marker, so an unknown header cannot be probed for a known prefix. A newer revision is rejected with a message that names both the header and the current one, and the file keeps its bytes. Nothing is written over it, so a downgrade is reversible: the newer app still finds the file it wrote.

The binding covers the source bytes and the relevant mapping. Keep the original binary, raw mapping or selected slice with the overlay. A backup restored from an archive remains a separate project. Derived analysis is rebuilt whenever the source, model or engine has changed.

A rejected open leaves the saved Program and the current workspace available. To return to an older Mint installation, restore an independent backup that the older installation supports.

## Coverage

`app/hosttest/program_migration_main.cpp` (CTest `program_migration`, plus `program_migration_debug` with an external debug sidecar) migrates a whole project per revision and per identity class — explicit raw mapping and an explicitly selected non-first fat Mach-O slice. Each fixture carries a patch, a type library with a typed data object, a name, a comment, a bookmark, a function seed, a local binding, a prototype, the source binding and an external debug binding, and each asserts that the parsed records are byte-identical afterwards, that every payload is readable, that analysis equals an independent clean analysis of the same source, and that a later edit, undo and redo still lands.

The recovery suite additionally checks read-only reopening of a current bound Program under injected write failure, rollback before publication, a failed migration against an incompatible mapping, and rejection of a newer header. Android update qualification still requires creating work with the oldest supported signed app and confirming reopen, edit and export after an in-place upgrade on the same data directory.
