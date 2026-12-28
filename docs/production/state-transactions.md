# State transactions: user edits, Program serialization, derived cache

Scope: the boundaries the STATE section of the roadmap asks to document and
verify. Code: `app/src/main/cpp/mint/analysis/program.{h,cpp}`,
`app/src/main/cpp/mint/program_session.cpp`,
`app/src/main/cpp/mint/analysis_session.cpp`,
`app/src/main/cpp/mint/db/analysis_cache.cpp` and
`app/src/main/java/com/ccs/mint/ui/ProjectArchive.java`. Verification:
`app/hosttest/program_recovery_main.cpp`,
`app/hosttest/project_process_death_test.py` and
`app/src/test/java/com/ccs/mint/ui/ProjectArchiveTest.java`.

Two kinds of state live in a session and they have different authority:

| State | Authority | Rebuildable |
| --- | --- | --- |
| Program overlay: names, comments, bookmarks, patches, code/data/function seeds, prototypes, locals, type and signature libraries | authoritative | no |
| Image with patches applied, discovered code, references, summaries, pseudo-C, `*.analysis` cache | derived | yes, by analysis |

A transaction exists so those two never describe different revisions.

## 1. User edit

`Session::editAnnotation` validates the candidate revision against the live
image without touching live state, then runs three stages:

1. **Commit** — `Program::edit` validates the full candidate state, writes the
   project file atomically and adopts the new overlay. The write is the commit
   point.
2. **Publish** — `Session::updateAfterEdit` replaces the image, re-discovers code
   (incrementally for patches, in full for boundaries and types), rebuilds the
   reference index and republishes the cache.
3. **Notify** — plugin event, listing/UI refresh.

Stages 1 and 2 are one unit. A checkpoint of the overlay, its types, the
undo/redo stacks and the revision is taken before stage 1. If stage 2 fails —
a refreshed image that no longer validates, a failed incremental or full
analysis, a failure injected by a host test — `Session::rollbackEdit`:

- rewrites the previous overlay to the project file, so the file and the memory
  model agree again;
- restores the annotation state and revision;
- rebuilds the image and signature library from the restored overlay;
- restores the previous discovery result when a structural edit replaced it
  and discards any reference groups that the rejected revision could have
  changed. The next reference query rebuilds them from the restored image.
- restores the undo/redo stacks, so a rolled-back edit leaves no history entry
  for a revision the user never had, and a rolled-back undo keeps its redo;
- returns the original cause with `edit rolled back, previous revision
  preserved`.

If rollback itself fails, the session reports itself unanalyzed
(`mode=unavailable`). Nothing derived is presented as current until analysis
succeeds again.

`Session::undoEdit` uses the same boundary and the same rollback.

### Cancelling a structural edit

The serial worker owns the Session through validation, publication and any
rollback. While it keeps the handle alive, another thread may poll
`analysisPhase()` and `progress()` or call `requestCancel()`. Progress can reach
100 while the worker is still finalizing or saving a cache. Only the completed
worker result determines whether the edit committed.

When membership, control flow or dependencies require full discovery,
`analysisStatusText()` records `mode=full`, the number of functions and the
reason. A stopped fallback returns `kCancelled` and includes its reason in
the error. The worker keeps the previous discovery result until the last
checkpoint. It restores that result, the previous mapped image, overlay and
history before making the Session ready again. This avoids running a second
full discovery to process Stop. A cache already renamed before the last
checkpoint is usable only if its dependency key matches the restored revision.

Detach the Stop action from the handle before calling
`finishEditCancellation()` on the worker. A late stop cannot undo a successful
return and must not cancel the next operation. See the
[host cancellation and timing checks](../../quality/roadmap/evidence/PERF-04/report.md).

## 2. Program serialization

`Program::save` writes `MINTPR04` to a `mkstemp` temporary in the project's own
directory, `fsync`s it, closes it, renames it over the project and then
`fsync`s the directory. Rename is the commit point, so a reader sees either the
previous file or the complete new one.

- Failure before rename (short write, `ENOSPC`, `fsync`, close) removes the
  temporary and leaves the committed file and the live overlay untouched.
- A crash after rename leaves the complete new revision; a leftover
  `.tmp.XXXXXX` is never read.
- A directory `fsync` failure after rename is not reported as a failed
  transaction, because the edit is already committed; the entry may be lost on
  power loss, the file content cannot be.
- Versions older than the current one are rewritten to `MINTPR04` after a
  successful validation; a newer or unreadable version is rejected without
  rewriting.

## 3. Derived cache publication

`AnalysisCache::save` uses the same temporary-plus-rename pattern and carries a
version, a payload length and a CRC32 in its header. `AnalysisCache::load`
verifies magic, version, length, checksum, bounds, enums and strict end-of-payload
before returning anything, and `Session::restoreAnalysisCache` additionally
checks the dependency identity (source, structural overlay, engine id, loader
contract) and that every restored address is still mapped.

A cache that fails any check is a **miss**, never authoritative state:

- truncated payload, checksum damage, leftover `.analysis.tmp.XXXXXX` from an
  interrupted publication, or a well-formed cache from another revision are all
  dropped;
- the overlay is untouched, references are rebuilt lazily, and full discovery
  runs and republishes the cache;
- an unwritable cache path only sets a diagnostic; the edit still commits.

The cache is never required for correctness, so no cache failure can roll back
user state, and no cache content can outvote the overlay.

### Discarding the cache on purpose

A rejected cache is self-healing: the full analysis that replaced it is saved
under the same path at the end of the run, so the rejection costs one full
analysis and leaves a good file. The user path exists anyway, because a cache can
be slow rather than invalid and because "it was rejected and rebuilt" has to be
readable, not guessed:

| Surface | Call |
| --- | --- |
| UI | tools sheet → *Discard analysis cache* (confirm dialog, then discard + reanalyze) |
| Headless / DSL | `mint_headless <input> --project <p> discard-cache` |
| Session / JNI | `Session::discardDerivedCache()`, `nativeDiscardDerivedCache` |

`Session::discardDerivedCache()` unlinks `<project>.analysis` and nothing else.
The contract is deliberately narrow:

- **Only the derived file moves.** The overlay, its revision, the patched image
  and the analysis already in memory are all left alone; the session stays
  analyzed for the revision it holds. `ENOENT` is not an error — the
  post-condition is "no cache file is left", which also holds when there was
  none, so a second discard is a no-op rather than a failure.
- **The next open cannot restore, by construction.** There is no "skip the cache
  once" flag to forget: the file is the dependency, and its absence produces
  `analysis cache not found` in the status, `mode=full`, and a republished cache.
- **The discard is readable.** The reason is written into
  `analysisStatusText()`, which `allWarnings()` re-exposes as the `program:` line
  of the analysis log, on every call — including the second one, which is how the
  user tells a recovery apart from an ordinary reanalysis.
- **A projectless session refuses** with `kUnsupported` instead of reporting a
  success it did not perform.

### Why a rebuild cannot carry stale proof annotations

A restored snapshot is trusted only for the fields `CodeAnalyzer::restore`
re-derives or re-proves. A rebuild starts from nothing instead, and the fields
that a cache file *does* carry without revalidation are the ones a test has to
watch: `warnings`, `callees` (validated as a superset, so an invented call edge
passes) and reference kinds. Those exact three are what the STATE-08 recovery
suite injects into a hand-republished cache: while the snapshot is intact they
must appear (`mode=restored`), and after damage, a foreign engine identity or a
foreign input identity they must be gone and the result must equal an independent
cacheless analysis. Removing the checksum check, the identity check or the
`unlink` each makes those tests fail, which is what keeps the detection honest
rather than asserted.

Limits, stated rather than implied:

- The discard removes exactly one file and does not sweep
  `<project>.analysis.tmp.XXXXXX` siblings; those stay reported by `recoveryText`
  until a cleanup pass removes them.
- The damaged-payload and foreign-identity cases publish the cache by hand with a
  valid checksum, so they prove detection, not a real interrupted write.
  Death during the cache write itself belongs to STATE-03.
- Discarding does not shorten the full analysis. It only guarantees the next one
  happens.

## 4. Import over a live session

`Session::attachProject` replaces the active Project with the imported one. It
stays a transaction over the same two halves:

1. **Validate** — the candidate is `Program::open`ed against a trial image built
   from the live mapping. Permissions, truncation, source identity, patch
   overlap, mapped addresses and every kind rule are checked before live state
   is touched.
2. **Adopt** — the candidate overlay, image, signature library, cache path, debug
   sidecar and plugin record become the session's.
3. **Publish** — the analysis is recomputed for the imported overlay.

A failure in 1 leaves the session alone. A failure in 3 returns the session to
the Project it had, which is the half a caller can still lose: the previous
file is re-opened, its overlay, patched image and signature library are rebuilt,
the analysis is recomputed without trusting the cache, and the caller gets the
cause with `import rolled back, previous program preserved`. If even that fails
the session reports `analysisMode=unavailable` rather than presenting the
imported overlay next to no analysis.

The imported file itself is not rolled back: it is a complete new revision
already committed by rename, and it stays valid for a retry. A rollback is
allowed to lose the session-only revision counter and undo history, because
every import — successful or not — replaces the Program instance. Every stored
fact survives: bytes, annotations, types, analysis.

## 5. Export

`Session::exportPatchedCopy` writes the mapped input plus the patch overlay to a
sibling `mkstemp` temporary, syncs it and publishes it atomically. Host builds
publish with `link(2)`. Android builds use the kernel's
`renameat2(RENAME_NOREPLACE)` so app-private storage can publish without hard-link
permission. Both operations refuse an existing destination, including a file
created by another writer while the export is being prepared.

- a process killed before publication can leave an ignored `*.tmp.XXXXXX` beside
  the unoccupied destination;
- an existing export and the mapped source are refused rather than rewritten —
  the source is never modified by an export;
- the temporary lives in the destination directory, so publication cannot cross
  a filesystem;
- publication is the commit point. A failed write, sync, close or publish
  removes the temporary and reports the stage with the storage cause. Android
  treats unavailable no-replace rename support as a publication failure.

The destination path is used as given, never re-rooted: `..` and `.` segments are
honoured by the kernel for the temporary, the publication and the directory
sync, so `dir/../dir/name.bin` publishes in `dir` and not in the working
directory. Containment of an export is therefore the *caller's* decision — Mint
does not confine an export to the project directory — and the collision rule is
the only thing that protects a file already reachable through such a path: an
existing foreign file there is refused before the copy (`export destination must
be a new writable file`) and stays byte-identical. An absolute path is the same
case with no relative part.

On Android this path is private staging in Mint's cache. Copying the published
file into the document the user picked follows section 6, "Document exports".

## 6. Archive and restore

`ProjectArchive` (Java) already stages: `restore` unpacks into a private staging
directory inside project storage, verifies size, manifest SHA-256, external
debug binding and, for sidecars, checksum and identity, hands the stage to the
native validator, and only then publishes the directory with `ATOMIC_MOVE`
without `REPLACE_EXISTING`. A refused archive leaves the staging shelf empty and
never overwrites a live project. Archive write streams into the caller's
destination, so the caller stages through a temporary file; a full destination
propagates and leaves the project files untouched.

### Project files in Documents/Mint

`ProjectFiles` keeps one file for each project in a folder that the user sees. The
private directory stays authoritative; the file is a derived copy of it, written as a
whole. Its format is version 2 of the archive: the manifest is always the first member
and additionally names the source file, the container format, the architecture and the
time, so `ProjectArchive.peek` can describe a file for the list without reading the
rest. The optional member `analysis.mint` is `program.mint.analysis` byte for byte.
Version 1 is unchanged and is what **Back up complete project** writes, because Mint
0.9 reads only that. An unknown version is refused as such, not as damage.

**Writing.** `ProjectFiles.save` opens all members first and keeps them open. The
engine replaces its files by a rename, so an edit during the write cannot mix two
states: the file has the state from the beginning of the write, and the project stays
marked as changed. The archive goes to `mint-<uuid>.mintproj.part` in the same folder,
is synced, and takes the name of the project by `ATOMIC_MOVE`. All writes of the
process run one after another on one thread (`Projects`), apart from the lifetime of
an activity.

**The link.** `project.link` in the private directory holds the file name, its size and
time, the hashes of the binary and of the work in it, when that version was saved, and the
sizes and times of the private files that went into it. The hash of the work is that of the
Program, followed by that of the external debug file when there is one. The link is
replaced by a rename after the file. For the first file it is written before it too,
because a file without a link counts as a second project. Comparing the link with what is
there gives the state:

| State | Condition | Next save | Next open |
| --- | --- | --- | --- |
| `NEW` | no link | a new file | private directory |
| `SAVED` | the file is as described, the private files too | nothing | private directory |
| `BEHIND` | the file is as described, the private files changed | replaces the file | private directory |
| `REPLACED` | the file has the same binary with other work and is later than the work here; the private directory still has the version of the link | nothing | the file becomes a project; the earlier private directory goes as soon as that project is open |
| `NONE` | the file is gone, holds another binary, an older version or the file of another project, or both sides changed | a new file under a free name | private directory |

"Later" compares the time in the manifest with the last work here: that is the time of the
private files, or the time in the link when that is earlier, because a restored directory
has new files without new work. The state is determined again after the `.part` is
complete, so a version that arrives during a save stays too. A file that was only renamed
is found by size, time and hashes, and the link follows it. Mint therefore never replaces
a version that it did not write, and a conflict ends in two files instead of a merge.

**One workspace.** The engine writes the whole Program with every edit, so two sessions of
one project would undo each other's edits. `ProjectStore.Lease` gives a project to the
workspace that asks last. The one that has it is told once, closes its session behind the
work that its thread still has, and finishes its window; the new one waits for that. This
is also the way when a window was left a moment ago and Android has not destroyed it yet.
Nobody removes a project that is leased or waited for.

| Death at | What stays | What the next launch does |
| --- | --- | --- |
| while the `.part` is written | the earlier file; a `.part` | the list removes the `.part` and writes the file again |
| before the rename of the first file | a link to a file that is not there | the state is `NONE`, and the next save writes the file |
| after the rename, before the link | the new file; the old link | the file has the hash of the private work, so the link is renewed and the next save replaces the file |
| after the link | the new file | nothing |
| during the first analysis | a project with its settings, which are stored before the engine writes the Program | Android restores the window with that project, and the analysis starts again |
| while a later version opens | both directories; the settings of the later one name the earlier one (`replaces`) | the list shows the later one, and a request for either opens it; the earlier one goes then, unless it holds work that is in no file |

**Reading.** A file of the folder goes through the same restore as an archive: allowed
names, bounds, hashes, end records, native validation, atomic publication. The link is a
part of the stage, so the project appears together with it. A document from the picker
counts as a file of the folder when it has the same name and holds the same version;
everything else is a new project.

The analysis is staged under its own bounds and moved to `program.mint.analysis`. It is as untrusted
as any derived cache: `AnalysisCache::load` checks it and `restoreAnalysisCache` compares
the dependency identity, so an analysis of another build, input or overlay is a miss and
the program is analysed again (section 3).

**Android.** Since API 30 an app reads and writes its own files in `Documents` without a
permission. It cannot see files of other apps or of an earlier installation, so those
are opened through the document picker. On API 26 to 29 `WRITE_EXTERNAL_STORAGE` is
needed; without it the projects stay private and sharing goes through
`cache/shared-projects`.

Tests: `ProjectFilesTest`, `ProjectListTest`, `ProjectArchiveTest` and, for the lease,
`ProjectManagementTest` on the JVM; `ProjectFilesDeviceTest` for the shared storage and
the windows of a device.

### Interrupted transfers

A backup or a restore can stop at any point: Mint's process is killed, the
storage provider fails or dies, the destination fills up, or access is revoked.
The policy below is what every one of those outcomes leaves. It is implemented
in `ProjectArchive.backup`/`transfer`/`restore`, `ProjectTransfer` (the Android
provider side) and `ProjectStore.sweepInterruptedTransfers`.

**Backup.** `ProjectArchive.backup` writes the archive to a private staged file
(`cache/mint-project-*.mintproj`), then opens the destination for writing only
after reading it and finding it empty, copies, syncs the destination where the
provider allows it, closes it and reads it back. The backup reports success
only when the read-back matches the staged archive byte for byte.

- A failure before the destination is opened for writing (no access, a full
  staging area, a destination that holds data, a provider that refuses the
  write) leaves the destination untouched and never removes it. The message
  says that nothing was written.
- A failure after it was opened (a full destination, a provider that stops
  responding, cancellation, a read-back that differs) is an
  `IncompleteDestination`. Mint removes the document and confirms that it can
  no longer be opened. `DocumentsContract.deleteDocument` alone is not trusted:
  it also returns `true` when the call never reached a live provider. The
  message says whether the incomplete file was removed. If it was not, it tells
  the user to delete it and that Mint will refuse it.
- Closing a provider stream does not report a failed flush, because the
  descriptor close is quiet. The destination stream therefore calls `fsync`
  before closing. `EINVAL`/`EROFS` (a pipe or socket from a provider) are
  accepted, and then the read-back is the only check. Any other sync error fails
  the backup.
- When Mint itself dies after the destination was opened, nobody can remove the
  partial document: the transient grant goes with the process. The partial
  document is instead **detectably incomplete**. A restore refuses every prefix
  of a backup (next paragraph), so it can never restore as valid.
- A provider process that dies while Mint holds its descriptor takes Mint with
  it: Android kills a client with a stable provider connection
  (`ApplicationExitInfo.REASON_DEPENDENCY_DIED`, "depends on provider … in dying
  proc"). That is the previous case. If Mint released the descriptor first, it
  reports the disconnect like any provider failure.
- A staged archive left by a dead process is removed by the next backup or the
  next project listing. A staged archive that belongs to a backup still running
  in this process is never removed.

**Restore completeness.** A sequential ZIP reader stops at the first byte that
is not a local header. Before STATE-02, a copy torn anywhere after its last member
restored, because each member was complete and verified. `restore` now consumes the
stream to its end and requires exactly one end-of-central-directory record with no
comment, and nothing after it. That record must count the members read and point
at a central directory naming each member, with the CRC and sizes the reader verified.
Every prefix of a backup is refused as `Incomplete project archive`. So are trailing
bytes and end records that disagree with the members. This needs no format change:
archives written by earlier builds carry the same records.

**Restore adoption.** The stage is `projects/.import-project-*`. The leading dot
can never be a project identifier, so a stage is never listed or opened, even
after a death. Older builds used the visible `import-project-<digits>`. Those
names are treated as stages too. The order is: stage and verify every member,
check the end records, validate natively, write a journal
`projects/.import-project-*.target` that holds the final id, commit the project
settings (name, raw mapping, navigation) for that id, then publish the directory
by `ATOMIC_MOVE`. A published project therefore always has its settings. Before
this change, a raw archive killed between publication and the first full open
left a project that could not be opened.

A sweep runs before every restore and every project listing. It never removes a
stage of a restore still running in this process. It removes:

- a stage left by a dead process;
- its journal, after abandoning the settings of an id that was never published;
- a journal whose project was published, keeping that project and its settings.

A stage that contains something Mint never writes (a directory) is left hidden
and not traversed.

| Death at | What stays | What the next launch does |
| --- | --- | --- |
| backup staging, staged | staged file; destination empty | sweep removes the staged file |
| destination opened, partial write | staged file; empty or torn destination | sweep; restore refuses the destination as incomplete |
| destination closed, verified | staged file; complete destination | sweep; the destination restores to the committed project |
| provider process death mid-backup | Mint killed with it, or a reported failure | torn copy refused, or removed and confirmed gone |
| restore after manifest, after input, validated | hidden stage | never listed; sweep removes it; retry restores |
| restore prepared | hidden stage, journal, settings | sweep removes the stage, the journal and the settings |
| restore published | project, its settings, journal | listed and openable; sweep removes only the journal |
| provider process death mid-restore | hidden stage, or Mint cleaned it and reported the failure | as above; the archive document is unchanged |

The committed source project is only read by a backup and is byte-identical
after every row. The archive document is only read by a restore.

### Document exports

The patched binary, the pseudo-C report and the confirmed version-tracking
pairs are written into a document the user picked. All three go through
`DocumentExport.export` with `ProjectTransfer.exportDocument`, so they share one
policy. Before STATE-02 each of them opened the document with `"wt"`, which
truncates it immediately, then streamed into it with no sync and no read-back,
and left a torn file on failure. If the user picked an existing file, a failed
export destroyed its previous content and could still report a provider-side
loss as success.

1. The content is produced completely into private staging,
   `cache/mint-export-*.staged`, before the document is touched. A failure here
   (the native export, a stale patch review, a full cache) leaves the document
   exactly as it was.
2. The document is read. If it is empty (the usual case for a new document),
   nothing else happens yet. If it holds data, the user chose to replace a file
   in the picker. Mint copies that content into `cache/mint-export-*.previous`
   and keeps 32 MiB of its own storage free while doing so. If the copy does not
   fit, the export stops with the document untouched.
3. The document is opened with `"wt"`. Since Android 10 a provider that serves
   its own file opens `"w"` without `O_TRUNC`, so a shorter export over a longer
   file would keep the old tail. The device suite checks that on Android 33. The
   staged file is copied, the stream calls `fsync` before closing (as for a
   backup), and the document is read back and compared by length and SHA-256.
   Only a matching read-back is reported as success.
4. If anything fails after the document was opened:
   - A **new document** is removed, and the removal is confirmed by reopening
     it, as for a backup. The message says whether it is gone or the user must
     delete it.
   - A **document that held data** is never removed. Mint writes the private
     copy back and reads it back. The message says either that the file keeps
     its previous content, or that the content could not be put back and the
     file may be incomplete.

   A failure before the document was opened says that the file was not changed.
   No failure is reported as an export.

| Death at | What stays | What the next export does |
| --- | --- | --- |
| content staged | staged file; document untouched | sweep removes the staged file |
| document opened | staged file; new document empty | sweep; a retry exports into it |
| 64 KiB into a new document | staged file; torn document (a prefix of the export) | sweep; a retry replaces the torn copy exactly |
| 64 KiB into replacing a file | staged file and the private previous copy; torn document | sweep removes both; a retry replaces the torn copy exactly |

The committed project and the source binary are only read and are byte-identical
after every row.

Limits:

- A torn export cannot be recognised later. A patched binary, a C report and a
  pairs file carry no end record, unlike a backup. The only protection is the
  read-back while Mint is alive. If Mint dies mid-write, the user is never told
  that the export succeeded, but a torn file can stay where the user put it.
- When Mint dies while replacing a file, the previous content is lost from the
  document. The private copy survives the death but cannot be written back,
  because the transient grant died with the process. The next export's sweep
  removes it, together with the staged file and any `*.staged.tmp.*` the native
  exporter left.
- A put-back that fails (the provider is gone or keeps failing) leaves a
  document that may be incomplete, and the message says so. Mint does not delete
  it: a provider may keep earlier revisions of the file, and deleting it would
  discard them.
- Reading a document back needs read access. The picker grants it with write
  access for `ACTION_CREATE_DOCUMENT`, and a backup already depends on it.

### What the entry names may be

An archive entry is accepted under its **exact** name. The six names Mint writes
are the whole vocabulary, and a name is either one of them or the entry is
refused — it is never resolved and repaired first:

| Form | Outcome | Reason |
| --- | --- | --- |
| `input.bin` and the other five | accepted; `analysis.mint` only in version 2 | written by Mint |
| `../escape`, `../../escape` | refused | traversal; the file would land outside the stage |
| `/absolute/input.bin` | refused | absolute; the stage is not consulted |
| `sub/input.bin` | refused | nested; the archive has no directory layout |
| `..\escape` | refused | a backslash is not a separator here, only a literal byte |
| `./input.bin` | refused | normalisation would be required to accept it |
| `.`, `..` | refused | not a file name |
| `sub/` | refused as a directory record | entry names carry no trailing separator |

Normalising would be a second name policy next to the whitelist, and the two can
disagree; refusing keeps one answer. A **second, independent** containment check
resolves the accepted name, normalises it and requires the result to be a direct
child of the stage. It is dead code for today's names by construction, which is
the point: a widened name policy cannot silently write outside the stage, it can
only produce a different refusal message. Removing both checks does not leave a
file behind either, because the owned-stage cleanup deletes the staged names
again — so the *neighbour map* is what proves containment, and the message is
what names the cause.

### Duplicate entries

Two entries with one name are refused (`Duplicate archive entry: <name>`), never
resolved last-one-wins. Both copies would be written into the same staging file,
so the second silently replaces the first while the entry count stays the same
and the count check cannot see it. With the manifest hashing the second copy, a
last-one-wins policy would publish the impostor without a diagnostic.

### Decompression bounds

Three limits, in the order they apply:

1. **Declared ceiling** — the size in the local header is compared to the
   per-entry limit (`manifest.mint` 16 KiB, `input.bin` 512 MiB,
   `program.mint` 16 MiB, `analysis.mint` 128 MiB, `debug.metadata` 256 B,
   `external-debug.bin` 128 MiB)
   *before* the first inflated byte, so a bomb costs nothing to refuse.
2. **Streaming ceiling** — the bytes actually inflated are counted and the read
   stops at the limit. This is the guard that bounds work: it holds even when the
   declared size lies and even when compression is extreme.
3. **Equality cross-check** — the inflated total is compared with the declared
   size, so a header and a stream that disagree are refused rather than half
   trusted.

Stated limit: the JDK's own `ZipInputStream` already verifies the declared size
and the CRC when the entry ends, but only there — after the whole entry has been
inflated. The streaming ceiling is what stops a bomb early; the JDK check is
credited with the two-way *consistency* guarantee, not with the bound. A
truncated entry therefore surfaces as a zip failure (`EOFException`, or
`invalid entry size` for a cut stored/recorded length), and a truncated archive as
`Incomplete project archive`.

### Identity and the selected Mach-O slice

The manifest is not itself hashed, so its `raw=` field — which decides how the
binary is parsed — can be edited without touching either digest. The archive
layer therefore does not vouch for identity; the native validator does. It opens
the staged binary exactly as the archive asks and calls `Program::open`, whose
recorded source string is
`format:architecture:entry:base:FNV-1a(file)`:

- a `program.mint` paired with a **different binary**, or taken from another
  project directory, differs in the fingerprint and is refused with
  `project belongs to a different binary or raw configuration`;
- a fat Mach-O archive whose `raw=` names a **slice other than the one the
  Program was recorded against** differs in the architecture field and is
  refused the same way, even though the other slice parses perfectly well;
- a container that does **not carry** the selected slice fails earlier in the
  loader (`universal Mach-O has no requested/supported little-endian native
  slice`) instead of falling back to a slice that is present.

The fingerprint is an accidental-mismatch guard, not a cryptographic digest: the
manifest SHA-256 covers the bytes, the source string covers *which* interpretation
of them the overlay belongs to.

## 7. Process death and cold start

A killed process, a low-memory kill and a fresh launch are the same event for
the files on disk: the last published revision is whatever the last successful
rename committed. The policy for what a reopen does with that is explicit
rather than inferred:

1. **Confirmed edits are the project file.** Every committed annotation is
   already in the published revision; the reopen reads it and rebuilds the image,
   discovery and derived views from it. Nothing about a death loses a confirmed
   edit.
2. **An unfinished operation is ignored and reported.** A death between
   `mkstemp` and rename leaves `<project>.tmp.XXXXXX`, and the same applies to
   `<project>.analysis.tmp.XXXXXX` for the cache. `Session` scans only those two
   patterns of the bound Project when it binds one, collects every match, sorts
   them and then caps the report at 32 — the cap is applied after sorting so it
   never depends on `readdir` order. The list is exposed as
   `interruptedTransactions()` and `recoveryText()`. The temporary is never read,
   so it cannot outvote the published overlay.
3. **The leftovers are never deleted automatically.** The scan is read-only. The
   file stays as evidence of the interrupted operation and is reported on every
   later open until a human or a future cleanup pass removes it.
4. **Recovery is visible.** `mint_headless recovery` and the `summary` tail print
   the policy line, the Android log gets the same line on a reopen that has
   something to report, and the line also states that history is session-only.
5. **History does not cross a process.** Undo/redo stacks live in the `Program`
   instance. After a cold start the first undo reports `nothing to undo` instead
   of replaying edits the dead process made.
6. **The derived cache follows its own rules.** It is optional. A cache from the
   previous revision (a death after the commit but before the cache was
   rewritten), a torn cache, or a corrupt one is a miss: full discovery runs,
   reports `cache not used`, and its result is the oracle for the reopen.
7. **Android restores navigation, never an open dialog.** When Android kills
   a backgrounded Mint for memory and the user returns through the launcher or
   Recents, the workspace task is recreated in a new process from its saved
   instance state. The same project reopens by rule 1 with the saved pane and
   address. An edit dialog whose Save was not pressed is not an edit. Its text
   is neither written nor restored, and the confirmed value stays.
   `app/src/androidTest/run_low_memory_kill.py` runs this on an emulator with
   a real lmkd kill, checked against Android's `ApplicationExitInfo` record.

`recoveryText()` is one line, always, whether or not there is a leftover: an
empty list still states the history policy, so the caller has a single shape to
render.

## 8. Storage paths: rename, link, fsync

The atomic publication used everywhere above is `rename`/`link` inside one
directory. Two differences are accepted rather than modelled:

- **Directory fsync.** `Program::save`, export and the debug metadata publish
  open the parent directory and fsync it, but a directory that cannot be opened
  (for example write+execute without read) only skips that step. The guarantee
  is therefore the rename, not the durable directory entry: the file content
  cannot be torn, but a power loss may lose the newest entry.
- **Filesystems without atomic rename.** Nothing here assumes `rename` is
  atomic across a crash except in that direction — a weaker filesystem degrades
  to "old or new or a leftover temporary", and the temporary is never read.
- **Document providers.** A destination chosen through the system picker is not
  a path, has no rename and may be a direct file descriptor, an appfuse proxy or
  a pipe. A backup therefore never relies on rename there. It writes into a
  confirmed-empty document, syncs where the descriptor supports it (a pipe
  answers `EINVAL`), reads the document back, and removes it if it is not
  verified (section 6, "Interrupted transfers"). An export uses the same
  sync and read-back. It removes a new document it could not verify, and puts
  back the previous content of a document it replaced (section 6, "Document
  exports").

## 9. Undo, redo and history

Undo is a user action on the overlay, so it runs through the same transaction as
an edit: the replay is committed first, and a failed derived publication rolls it
back and keeps the step available (`Session::undoEdit`). History belongs to the
snapshot, which is why a rolled-back edit leaves no entry for a revision the user
never saw and a rolled-back undo keeps its redo.

### One step per related edit

A user edit that only makes sense as a whole is **one** history step and **one**
commit point. `Session::editAnnotations` (and `Program::editMany` below it) takes
a set of records, validates each against the tentative overlay of the records
before it, writes the resulting revision once and pushes a single entry:

| Related records | Why they belong together |
| --- | --- |
| a prototype and the types it needs | undoing the type alone leaves a prototype whose parameter type no longer resolves |
| a code patch and the function boundary that gives it a body | the bytes and the boundary describe one function; either alone is a half state |
| a boundary change and the function it moves | same function, two records |

The guarantee is exact: one undo restores every record of the step, one redo
reapplies every record, and the replay validates and writes the whole set at once
so an interrupted replay cannot stop in the middle. A failure **anywhere** in the
batch — the second record's own validation, the storage write, the derived
publication — leaves no partial state and no history entry. The refused edits are
the interesting case: a batch whose second record overlaps an existing patch is
refused before anything is committed, with the undo and redo stacks untouched, so
the failure cannot be mistaken for a successful one-record edit.

The batch is bounded at **64 records** per step and 64 KiB of spec text. A record
repeated inside one batch keeps its first `before` and its last `after`; it is one
state transition, not two steps.

### Depth limit

The history keeps at most **64 undo steps** (`Program::kHistoryDepth`). The 65th
edit drops the oldest step off the bottom of the stack. What dropping means:

- the *state* the dropped step produced stays reachable — undo stops there;
- the dropped step's own transition is gone; after the stack is exhausted undo
  reports `nothing to undo` and the state before the oldest kept step cannot come
  back;
- redo cannot resurrect it either: the redo stack only ever holds steps that are
  still in the undo stack, so it ends at the newest revision, never at the
  dropped one.

### Session-only

Undo/redo history lives in the `Program` instance and is **not persisted**. A
reopen, an import or a cold start begins with an empty history: `undoDepth()` and
`redoDepth()` are 0 and the first undo reports `nothing to undo`. Nothing that
*does* look undoable after a reopen is a leftover: every step in the stack belongs
to an edit of this process.

The UI must not promise otherwise. The undo and redo actions check the depth first
and, when it is empty, explain the policy — "Undo history lives in this session
only, so a reopened project starts with an empty history" — instead of showing a
status code. `Session::recoveryText()` states the same policy and the depth on
every call, including a recovery line with nothing else to report.

### Surfaces

| Surface | Call |
| --- | --- |
| UI | tools sheet → *Undo edit* / *Redo edit* (depth-checked) |
| Headless / DSL | `mint_headless <input> --project <p> undo`, `redo`, `edit-batch <spec>` |
| Session / JNI | `Session::editAnnotations`, `Session::editBatchText`, `nativeEditBatch`, `undoDepth()` / `redoDepth()` |

The `edit-batch` spec is one record per `<address> <kind> [value]`, separated by
`;` or a newline, `#` starting a comment line. Both non-UI surfaces route to the
same `Session::editAnnotations`, so neither owns a second history and their
persisted bytes match a direct-API sequence step for step.

## 10. Derived-artifact invalidation

Every edit names, in one declarative table, which derived artifact it makes
obsolete and how far the effect reaches. Code:
`app/src/main/cpp/mint/analysis/invalidation.{h,cpp}`. Nothing else decides
invalidation: `Program::editMany`, `Program::replay`, `Program::restore`,
`Session::editAnnotations` and `Session::updateAfterEdit` all ask the table.

Artifacts are `discovery`, `ir`, `ssa`, `references`, `pseudo-c`, `cfg`,
`case-tables`, `summaries`, `type-bindings` and `callee-facts`. Extent is per artifact:

| Extent | Meaning |
| --- | --- |
| `none` | the artifact still describes the new revision |
| `function` | the artifacts of the edited function only |
| `program` | every artifact of that kind |

The rows, verbatim from the table (each carries its rationale):

| Edit class | Invalidates |
| --- | --- |
| bookmark | nothing |
| comment | pseudo-c=program |
| name | pseudo-c=program, summaries=program |
| local-binding | pseudo-c=function |
| prototype | pseudo-c=program, summaries=program, type-bindings=program, callee-facts=program |
| code-patch | discovery=function, ir=function, ssa=function, references=program, pseudo-c=program, cfg=function, case-tables=function, summaries=program, type-bindings=program, callee-facts=program |
| table-patch (`data`) | every artifact, program |
| boundary (`function`) | every artifact, program |
| type-change (`type-library`) | every artifact, program |
| library-import (`signature-library`) | pseudo-c=program, summaries=program, type-bindings=program, callee-facts=program |
| option-change | every artifact, program |
| source-change | pseudo-c=program |
| unknown kind | every artifact, program |

Rules the table encodes:

- An incremental code patch re-decodes and re-lifts the owners of its edited
  bytes. References, summaries, type bindings and pseudo-C are invalidated
  across the program, since pseudo-C uses memory and ABI facts from transitive
  callees. Only the code-patch row may keep reference dependency groups.
- Full discovery after structural edits invalidates all cached views. It can
  change program structure outside a patched range.
- **Nothing is re-decoded for a text edit.** Comments, names, prototypes,
  libraries and options of the overlay change rendering and ABI facts, not bytes.
- **A bookmark costs nothing.** It is listing decoration and reaches no derived
  view, so it must not even clear the whole-program reports: a spurious rebuild
  is a real cost, not a free safety net.
- **What is known about called functions outlives words.** `callee-facts` is what
  the texts keep about the functions they call: bodies, signatures, memory effects
  and types. It follows from code, declarations and types. A name, a comment, a
  bookmark, a local name and the source path leave it alone, so the new text needs
  no second look at the callees. Every other row forgets it at once. It is never
  stale: it is there, or a text finds it again.
- **Unknown goes wide.** An unrecognised kind is a whole-program rebuild.
- **A rebuild entry point invalidates independently of any row.** `reanalyze()`,
  `attachProject` and its rollback clear the rendered artifacts: they replace the
  analysis or the overlay wholesale, so the previous rendering cannot survive
  them even though no annotation row fired. This is what keeps a rolled-back
  import's stale IR from being served after the retry.

An invalidated artifact is not served as current. It has a per-kind epoch,
cause and revision, reported by `Session::derivedStatusText()` /
`mint_headless derived-status`; rendered artifacts carry a per-address epoch
stamp and are rebuilt on their next read. `MINT_DISABLE_INVALIDATION=1` leaves
every epoch alone, which is how a stale read is demonstrated: the same
`decompile`/`ir` output is printed again. The line `callees` of the same report
counts what is kept about called functions, and how often it was worked out and
used again (`effects=<worked out>+<used again>`, the same for `types`).

Function-scoped invalidation evicts all cached addresses associated with each
affected owner. After the first read refreshes that owner's status, its other
addresses still rebuild on the next read. Functions outside the edited scope
keep their cache entries.

### A patch that touches data uses the table-patch row

`code-patch` can keep `function` extents for structural artifacts while
incremental discovery succeeds. The edit names all owners whose decoded ranges
it overlaps so their IR, CFG and case tables are refreshed.

A `patch` of bytes that lie outside every decoded function has no such owner. It
is almost always a jump table, a pointer word or another data dependency of code
that is still perfectly decodable, and the readers of those bytes are the
*functions that reference them*, which the edited address does not name. Naming
the raw address instead leaves a stale set no function-keyed view ever matches:
the recovery proves the new table, but the rendered case labels still describe
the old one, because nothing bumps the artifact epochs the render cache checks.
A full discovery that re-proves the table is not enough on its own — the artifact
that prints `case 2ULL` from it stays `current` and the pre-edit `case 0ULL` is
served.

`Session::invalidateArtifacts` uses the table-patch row when the patch range
includes bytes outside decoded instructions or reaches no known function. This
includes a single patch that crosses from code into data. The row invalidates
the rendered artifacts across the program even when discovery can prove its own
dependencies unchanged and stay incremental.

## 11. Incremental, restored and fresh results are the same revision

Three sources can produce the derived view of one revision: the live incremental
update, the cache a reopen restores, and a cacheless full analysis. They are
required to be *semantically* identical, which is a stronger claim than equal
counts — the counts can agree while every address, label and edge is wrong.

`app/hosttest/program_cache_main.cpp` (`equivalenceBreadth`) makes the claim
checkable. One fixture carries a call graph, a conditional, a recovered switch
table whose mapping is proven but not one-to-one, two user-typed pointer words and
a seedable gap; a run of edits moves every compared fact — a name and a comment, a
type and a prototype, two xrefs, a case-body immediate, the table itself, the call
target, the conditional and the function boundary. After each edit the live
result, a reopen of the published cache and an independent cacheless full analysis
of a copied overlay are compared pairwise.

The compared facts, one block each:

| Class | Compared |
| --- | --- |
| function membership and extents | statistics, every entry, name, origin, extent, owned instruction list, `exitedTo`, tail calls, entry evidence, exception support |
| decode modes | per instruction size, flow, target, `architectureAt` and rendered text; per function mode and entry mode |
| CFG edges and predecessors | per block terminator, typed successors, predecessors, exception successors with their LSDA actions, exception predecessors, and the rendered CFG |
| switch case mapping | per site table, selector address/register/width, target set and every `case -> target` pair |
| callees, callers and xrefs | callee lists, caller lists, the reference index and every function's reference text |
| summaries and prototypes | the interprocedural text and every function's ABI text |
| types and type bindings | the serialized type library and every function's local bindings |
| pseudo-C and IR facts | the IR text, the decompiled body, its named/typed anchors and the listing rows |

Deliberately **not** compared, because they are not part of the revision:

- the raw pointer value of a snapshot string or of any container inside analysis;
- the discovery order of the function vector, and symbol order in a listing — a
  reorder with identical membership is not a difference;
- the intermediate parse of the analysis option map and other session-only state,
  which no revision owns.

A count-only assertion is not accepted as evidence for any class, which is why the
case mapping has its own block: the remap keeps the target *set* and only moves
the labels, so a set- or count-based test passes over exactly the defect this
contract exists for.

### Negatives

Comparison alone cannot tell a correct result from two equally stale ones. So
every class is substituted with its pre-edit value and the substitution must fail
in **exactly** that class — for the incremental and the restored source alike. A
class the fixture cannot move reports as an explicit no-op instead of a silent
pass: `case mapping` is x86-64 only, because the recovered table needs an ELF64
container with a non-writable data segment, and `decode modes` moves only on ARM,
where a `blx` interworking call flips a freshly reached callee to Thumb. An
equal-length change is caught too: a view with one field appended still differs.

## Verification

`app/hosttest/program_recovery_main.cpp` covers, with assertions on the
recovered revision rather than only on the absence of a crash:
- injected failure of the publication half for a structural edit, a metadata
  edit, an undo and a redo: previous bytes, annotations, revision, analysis and
  history all survive, the persisted file equals the live overlay, and a retry
  of the same operation then succeeds;
- truncated, checksum-damaged, leftover-temporary and previous-revision caches:
  each is refused with its own diagnostic, the analysis equals the committed
  revision, and the cache is republished;
- 40 randomized edit/undo/redo steps with random injected faults, each step
  required to end at exactly one revision, accepted revisions compared against
  an independent cacheless full analysis, and periodic reopens compared with the
  live revision;
- export: one-byte writes are joined. `ENOSPC` at write, sync and publication,
  an unavailable publication syscall and denied directory access leave the
  requested name absent. The source, an existing destination and a destination
  created during the final sync stay byte-identical;
- export deaths, mid-copy and after publication: absent file plus one
  unpublished temporary in the first case, a complete file and no temporary in
  the second;
- import: a provider-abandoned short read, a file without read permission, a
  binding write that fills the disk and an injected failed republication — the
  previous Project, its overlay, analysis and views survive, the imported file
  is not rewritten, and the retry installs exactly the refused revision;
- import deaths on both sides of the rename: the reopen lands on the last
  published revision with the overlay whole;
- a directory that cannot be opened for fsync still commits a save and an
  export — the weaker entry-durability guarantee asserted as it is;
- project read-back with no checksum: a format-valid byte flip is accepted
  silently, so the test asserts that instead of a checksum that does not exist;
- recovery: a clean Project reports nothing unfinished, its own two temporary
  patterns are reported sorted while a neighbour project's temporary is not, and
  a leftover never changes the analysis;
- atomic history: a type plus its dependent prototype, and a patch plus its
  function boundary, undo and redo as one step each, asserted through the
  persisted bytes on both sides of the step; a batch refused at its *second*
  record leaves both stacks and the bytes exactly as they were; an injected
  publication failure of a batch leaves no entry and no partial state, and the
  retry is one step; the depth cap is asserted at exactly 64 with the oldest step
  unreachable and unrecoverable by redo; a reopen reports `nothing to undo`, states
  the session-only policy, and its first undo reverses only its own new edit;
- headless parity: the same baseline, batch and undo/redo sequence through
  `mint_headless edit-batch` persists byte-identical revisions to the direct API
  at the batch, undo and redo points.

`app/hosttest/invalidation_main.cpp` covers the invalidation contract on a
two-function fixture: the table shape (one row per task-named kind, none for an
unknown kind, no row without a kind, a bookmark reaches nothing, only the patch
keeps reference groups), then one case per row that asserts the lazily rendered
artifact reports `STALE` under the row's own cause, the discovery rebuild really
runs (or does not), and the rendering — IR, pseudo-C, CFG, discovery, summaries,
types, ABI text, listing — really changes. The conservative direction gets its
own case: a bookmark leaves every artifact current, serves every cached rendering
and stays `mode=metadata`. A function-scoped row is proven not to rebuild the
other function by the render counter. Replacing the Program (`attachProject`) is
proven to republish the IR instead of serving the previous revision's constant.
Three rows (code-patch, type-change, prototype) are then removed in turn with
`invalidation::ScopedDrop` and the same case has to fail; the failing checks are
recorded in `quality/roadmap/evidence/STATE-06-invalidation-contract.md`. Two
owner cases cover a shared tail (one address in two instruction sets, both of
which must be re-rendered) and a boundary edit that re-owns an address. The suite
also reads two cached addresses of the same owner after function-scoped edits and
checks that full discovery repopulates IR outside the patched function. The
interprocedural Session suites compare cached caller memory and type facts with
fresh output after edits. The rendered cache is keyed by `(address, owner)`, and
an unresolved owner falls back to whole-artifact invalidation. With
the table disabled, nothing is invalidated and the pre-edit rendering is returned
verbatim.

`app/hosttest/invalidation_headless_test.py` proves the same through the user's
surface: a patch followed by `decompile`/`ir` in one process prints a different
result than the pre-patch rendering, and with `MINT_DISABLE_INVALIDATION=1` the
pre-patch text is printed twice byte for byte while `derived-status` reports
`pseudo-c STALE by code-patch` and `ir STALE by code-patch` only in the enabled
run.

`app/hosttest/program_recovery_main.cpp` adds the import case the contract
exists for: a rolled-back import is retried, and the IR of the retried revision
must carry the imported constant (`11:8`, not the abandoned `9:8`). Its CTest
cap is 300 s because the suite runs ~135 s under ASan. `MINT_RECOVERY_IMPORT_ONLY`
runs just the import cases while an unrelated block is red.

`PlatformJniProbe` (real JVM + native engine) covers the same boundary through
JNI: a two-record `editBatch` is one depth step, its undo reverts both records to
byte-identical state with a separate two-edit/two-undo sequence, the redo
reapplies both, a second-record refusal throws with both stacks and the bytes
untouched, and a reopen reports depth 0, `nothing to undo` and the session-only
policy line.

`app/hosttest/project_process_death_test.py` kills a real child: `mint_headless`
is SIGSTOPped by `MINT_TEST_STOP_AT` on a save boundary and then SIGKILLed there.
The boundaries are a partial temporary, a complete unpublished temporary and an
already published revision. Each death is followed by a cold start in a fresh
process, asserted to keep every confirmed edit, drop the killed value, report
the leftover without consuming it, refuse a stale or torn cache with `cache not
used`, and produce views identical to an independent cacheless full analysis.
A project with no leftover must answer `nothing to undo`.

`ProjectArchiveTest` (JVM) covers a full destination, a provider disconnect
mid-restore, denied project storage and a corrupt entry CRC, each asserted to
publish nothing and to leave a clean retry. Its containment cases build archives
with hand-written local headers (`ZipOutputStream` always hides the declared
sizes behind a data descriptor, so it cannot express a lying one) and compare a
SHA-256 map of every neighbouring file before and after: the traversal matrix,
the directory record, duplicate entries with identical and with differing bytes,
a declared size above the limit, an inflated size above the declared one, a
1 MiB ratio bomb against the 16 KiB manifest ceiling, and an entry truncated
mid-stream. One positive case restores a valid archive while a foreign file and a
foreign project directory share the storage, and asserts the neighbours are
untouched.

`ProjectArchiveTest` also covers the interrupted-transfer policy. Every prefix of
a backup is refused as incomplete, and so are trailing bytes and disagreeing end
records. A hand-written archive still restores once it carries a real central
directory. The backup cases cover a verified copy and its stage order, a
destination that fills after opening (removed), one that cannot be removed (torn,
reported and refused), a provider that keeps only a prefix (read-back), failures
before writing (never removed), cancellation after opening, and the staging sweep.
The restore cases cover settings prepared before publication from a hidden stage,
settings abandoned when publication fails, and the sweep of dead stages, journals
and stage names from older builds. With the end check, the read-back or the hidden
stage name removed, 3, 1 and 1 of these tests fail.

`ProjectArchiveProviderFaultTest` (device) goes through a real `DocumentsProvider`
that the test APK runs in its own process and UID. Mint reaches it through
`ContentResolver`, Binder and a URI grant. The cases are a verified backup that
restores, a revoked grant (backup and restore), a provider that refuses writes, an
appfuse descriptor that returns `ENOSPC` after 64 KiB, one that returns `EIO`
(backup and restore), a pipe that keeps only a prefix, and a pipe that ends
exactly at the central directory. Each case checks the user's message, the
committed project, the bytes the provider kept, and a retry.
`ProjectArchiveProcessDeathTest` with `app/src/androidTest/run_archive_process_death.sh`
SIGKILLs Mint at each backup and restore boundary in the table of section 6, and
kills the provider process mid-transfer. The table's outcome is then checked in a
new process, including the recorded `ApplicationExitInfo` reason.

`DocumentExportTest` (JVM, 15 tests) runs the export policy against a destination
with switchable faults. A new document gets only a verified copy and is untouched
until the content is complete. A failed producer or a refused write never opens
or changes the document, even one that holds data. A full, torn or dropped write
removes a new document, or reports it when it cannot be removed, and cancellation
after opening removes it too. A replaced document is exact when the export succeeds
(no old tail). When the overwrite fails, the previous content comes back verified.
A put-back that fails or is dropped is reported and never removed. The sweep removes
only dead staged files, previous copies and native temporaries. A previous copy that
does not fit in Mint's storage stops the export before writing. With the put-back,
the previous copy or the read-back removed, 3, 6 and 3 of these tests fail.

`PatchedExportProviderFaultTest` (device) runs the workspace's patched export, the
native `exportPatchedCopy` into staging, through the fault provider. It covers:

- a verified export, byte-equal to the native exporter's own output;
- a revoked grant (unchanged, then a retry);
- a provider that refuses writes over an existing file (unchanged);
- `ENOSPC` and `EIO` after 64 KiB into a new document (removed, provider still up);
- a pipe that keeps a prefix (read-back mismatch, removed);
- the platform fact that `"w"` keeps the old tail;
- replacing a longer file (exact, no tail);
- `ENOSPC` while replacing a 4 KiB file (put back and verified, then a retry);
- `EIO` while replacing a 100 KiB file (put-back also fails: reported, not deleted,
  then a retry);
- a text report over a dropped pipe and over a longer file.

Each case checks the message, the provider's bytes, the committed project and the
private staging. Opening exports with `"w"` instead of `"wt"` fails 2 of these
cases. `run_archive_process_death.sh` adds `export:staged`, `export:opened`,
`export:partial` and `export:overwrite` and checks the export table above in a new
process.

`ArchiveJniProbe` (real JVM + native engine) covers identity and slice selection
through the real validator: the matching binary/Program pair publishes and its
edit survives; a byte-flipped binary with the manifest re-hashed and the old
Program is refused; a fat Mach-O archive whose manifest names the other slice is
refused while the validator's `arch=` line proves that other slice really was the
one parsed; and a container that does not carry the selected slice fails in the
loader. `program_recovery` covers the relative export destination — `..` and `.`
honoured, no file in the starting directory, no temporary outside the final one,
a foreign file reachable the same way refused byte-identical — with the whole
fixture tree compared before and after.

`program_cache` (`equivalenceBreadth`, x86-64, AArch64 and ARM) is the equivalence
suite of section 11: nine edits per architecture, each followed by the
incremental/restored/fresh-three-way comparison above, then one substitution per
class that must fail in that class. It also pins the table-patch rule from both
sides: a patch of instruction bytes still reports `incremental` with exactly one
reanalysed function, and a table remap reports `ir STALE by table-patch` and
`pseudo-C STALE by table-patch` before the labels are re-derived. Removing the
reclassification from `Session::invalidateArtifacts` makes the remap step fail
with `current: case 0ULL` against `full: case 2ULL`, and restoring it makes the
same case pass — the defect is documented in
`quality/roadmap/evidence/STATE-07-equivalence.md`.

The AArch64 neighboring-branch test compares the same three sources after a
patch, undo and redo. A branch can share the instructions of a neighbor discovered
by a call while preserving both entries. A user-declared neighboring boundary
keeps those instructions in the neighbor's body.

Run:

```sh
cmake -S app/hosttest -B build/state01 -DCMAKE_BUILD_TYPE=Debug -DMINT_HOST_SANITIZE=ON
cmake --build build/state01 --target mint_program_recovery_test mint_program_cache_test mint_headless -j8
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/state01/mint_program_recovery_test
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./build/state01/mint_program_cache_test
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  python3 app/hosttest/project_process_death_test.py ./build/state01/mint_headless
./gradlew :app:testDebugUnitTest --tests 'com.ccs.mint.ui.ProjectArchiveTest'
./app/hosttest/run.sh archive
```

## 12. The seeded stateful schedule

The suites above prove one transaction class each. `app/hosttest/program_state_main.cpp`
(`mint_program_state_test`, CTest `program_state`) is the shape they do not have: one
long mixed schedule under one seed that ties them together, so a revision is compared
against an independent analysis after every fifth step and not only after the edit the
author thought of.

What it owns and what it only borrows:

| Class | Owned by | Used here |
| --- | --- | --- |
| cache equivalence breadth, per-class substitution negatives | `program_cache` (`equivalenceBreadth`) | `program_facts.h` class blocks, reused verbatim |
| ENOSPC, SIGKILL at publication, batch atomicity, depth cap | `program_recovery` | one injected `ENOSPC` publication step |
| every stored revision and its migration | `program_migration` | one `MINTPR01` stamp-and-reopen step |
| archive refusals, duplicate and traversal entries, checksums | `ProjectArchiveTest`, `program_recovery` | one round trip through the real `ZipReader` and a staged import |
| artifact invalidation, row-removal mutations | `invalidation` | stale-before-read and current-after-read assertions |
| undo/redo atomicity, session-only history | `program_recovery` | random undo/redo steps; history asserted empty after reopen |

The schedule mixes names, comments, bookmarks, prototypes, type changes, function seeds,
typed data words, local bindings, code patches, table patches, analysis-option changes,
undo, redo, reopens, cache damage, a migration, an archive round trip, an export, one
injected storage failure and one overlapping patch that must be refused. At least one
corrupted cache, one archive round trip, one `MINTPR01` migration and both refused steps
are forced inside the shortest allowed run.

Invariants after **every** step:

- the input image is byte-identical — an export writes a sibling file, an import
  replaces the project, neither rewrites what is analysed;
- a refused step leaves the whole authoritative state (project bytes, source bytes, type
  library, revision) where it was;
- an accepted step leaves a current-revision (`MINTPR04`) project whose overlay equals
  the live one when read back into a second `Program`;
- an edit that invalidates derived artifacts reports them `STALE` before anything reads
  them.

At **every checkpoint** (each fifth step and the last):

- all eight classes — function membership and extents, decode modes and entry evidence,
  CFG edges and predecessors, switch case mapping, callees/callers/xrefs, summaries and
  prototypes, types and type bindings, pseudo-C and IR facts — equal a cacheless full
  analysis of a copy of the overlay, and equal it again from a reopen;
- the artifacts a read clears are current again.

A failure means one of exactly two things, and the message says which: a step reached a
state its own transaction should have prevented, or the live analysis disagrees with a
fresh full analysis in a named class at a named line. Both are product defects, not
harness noise; the seed and the step index reproduce the run.

Run it:

```sh
cmake -S app/hosttest -B build/state01 -DCMAKE_BUILD_TYPE=Debug -DMINT_HOST_SANITIZE=ON
cmake --build build/state01 --target mint_program_state_test -j8
MINT_STATE_STEPS=12 ./build/state01/mint_program_state_test   # CI short run, ~2 s
./build/state01/mint_program_state_test                       # long default, 120 steps
MINT_STATE_SEED=0xdeadbeef MINT_STATE_STEPS=40 ./build/state01/mint_program_state_test
```

`MINT_STATE_SEED` selects the schedule; the default `0x51a7e5eeda11` never changes, so CI
is deterministic and a green run says something about the tree rather than about luck.
`MINT_STATE_STEPS` is `12..400`, default `120`; `run.sh ci` sets `12` through the
environment, and the CTest timeout is 600 s against ~20 s for the 400-step run under
ASan. `MINT_STATE_TRACE=1` prints every step with its revision.

Reproducibility is asserted, not assumed: the run regenerates the schedule from the seed
and requires the two vectors to be identical before executing one. The schedule is
printed with its accepted, refused, reopen, corruption, archive, migration, fault and
overlap counts, so an evidence file can quote the composition it actually ran.

## Limits

- The schedule runs one architecture (x86-64, the only one with a recovered switch
  table) on one hand-built ELF fixture, so the three-architecture sweep stays with
  `program_cache`. A defect that needs a second ISA or a real compiler-produced body
  is out of its reach.
- `summaries` and `type-bindings` are re-derived by the next analysis rather than by
  the reader, so the checkpoint requires them equal to the fresh analysis but does not
  require the artifact flag to clear. The other eight artifacts must be current after
  the reads. A stale flag there is invisible to the suite; stale *content* is not.
- The export step compares bytes, not analysis classes: a seeded function extends
  discovery and the seed is overlay state the exported file does not carry, so the
  exported copy is only proven to open and analyse on its own.
- The archive step writes the three authoritative entries with a store-only ZIP built in
  the test. The Java writer and its refusal matrix stay with `ProjectArchiveTest`; the
  round trip proves the state survives the format, not the writer.
- The equivalence contract compares the *derived* view of a revision, not the
  overlay bytes: an annotation that reaches no derived artifact (a bookmark) is
  proven in `program_recovery`, not here.
- The fixture is a blob, not a compiled program, so the compared pseudo-C and
  summaries describe a synthetic body. A C compiler corpus would widen the shapes,
  not the class set.
- `decode modes` cannot move on x86-64 or AArch64 from a single-ISA raw blob, so
  the class is compared but constant there; only ARM interworking moves it. A
  mixed ARM/Thumb fixture is the obvious widening.
- `case mapping` needs the x86-64 matcher, which requires an ELF64 container with
  a non-writable data segment; AArch64 and ARM have no fixture table and the class
  is an explicit no-op for them.
- The oracle reads the same authoritative overlay file, so a defect that is in
  the overlay itself (not the derived analysis) is invisible here; that half is
  `program_recovery`'s.
- The suite compares eight class blocks per step over three architectures. It runs
  ~15 s at `-O0` and ~2 min under ASan, which is why it carries a CTest timeout
  instead of joining the fast set.
- IR, CFG and pseudo-C each keep at most 64 rendered entries and 4 MiB of
  charged payload per Session. The key includes the address and owning
  function. Each pane evicts its least recently used entries first. A result
  larger than the budget is returned directly. The charge includes nested
  diagnostics, source ranges, layouts and their notes. Map overhead and
  temporary rendering memory are outside this figure.
- Lua and plugin queries can reuse a rendered result without changing its
  eviction priority. Their misses leave the navigation cache unchanged.
  Function-scoped edits evict affected entries. Full discovery and session
  replacement clear all three caches. On the serial worker,
  `Session::trimDerivedMemory()` also releases the generated type header and
  callee working sets while keeping the Program, undo history and disk snapshot.
- `function` extent is honoured for the rendered artifacts, which are keyed by
  address and stamped with their function. The invalidation *flag* is still
  per artifact kind, so a status read says "stale" while a read of an untouched
  function is a cache hit rather than a rebuild.
- `MINT_DISABLE_INVALIDATION` is read once at process start and flipped through
  `invalidation::setDisabled` in-process; there is no per-session switch and no
  Android property.
- The table is compiled in, not data-driven from a file. Adding a new artifact
  means touching `Artifact`, the status surface and the test, so the compiler and
  the suite fail rather than a stale table heading the wrong direction.
- Option changes are session-only and reset on every open; they are not part of
  the persisted overlay and therefore not part of the cache identity of a reopened
  program beyond the effective-value hash.

- The publication injection points are host-test only
  (`MINT_HOST_TEST_SESSION_EDIT`, `MINT_HOST_TEST_PROJECT_IO`); the Android
  build has no synthetic failure switch.
- A process death is proven at the project-file boundaries — before and after
  rename for save and import, mid-copy and after publication for export — and for a
  corrupt cache. Death in the middle of the post-commit analysis is covered by
  the rollback path, not by a killed process.
- The Program format carries no checksum. A truncated or structurally invalid
  project is refused; a byte flip that leaves a valid value is accepted in
  silence. The derived cache and the archive do carry CRC/SHA-256 and are checked.
- Undo history is session-only, capped at 64 steps, and not persisted; the UI
  must not promise persistent undo. The cap drops the *oldest* step, so 65 rapid
  edits make the first one unreachable rather than growing memory.
- History is a `Program`-instance property: an import replaces the Program, so a
  successful import also clears the history of the previous Project. That is a
  consequence of the atomic replacement, not a separate policy.
- `undoDepth()`/`redoDepth()` are plain live reads with no lock. The UI renders
  them on the serial worker next to the undo it guards, but a caller that reads
  them from another thread races with an in-flight edit instead of blocking.
- An `edit-batch` spec is not exposed to Lua; the DSL and JNI take it as text.
  A record repeated inside one batch is not collapsed into two steps (first
  `before`, last `after`), so it cannot be undone halfway either.
- Archive containment is proven for the entry-name forms above, not against a
  fuzz campaign on the ZIP container itself; that campaign is `SEC-02`. Path
  names are compared byte-wise, so a UTF-8 name that *renders* like one of the
  five but differs in bytes is refused, and NFC/NFD equivalence is not attempted.
- An export is not confined to the project directory; `..` is honoured because
  the destination is caller-chosen. The project storage root still refuses to be
  a symbolic link, but a *destination* may walk through one.
- Directory `fsync` degradation on filesystems without it is accepted as a
  post-commit cache/entry loss, not a rollback.
- The Android lifecycle is only half provable on a host. The host suite proves
  the on-disk half that every lifecycle event funnels into: kill, cold start,
  confirmed revision, ignored leftovers and refused stale cache. On an Android 33
  emulator, `WorkspaceOpeningUiTest` covers background/resume, rotation and
  Activity recreation. `run_low_memory_kill.py` covers a real lmkd kill and the
  cold start after it. The in-app verifier of that journey,
  `LowMemoryKillDeviceTest`, checks the recovery line, session-only undo and
  equivalence with a clean analysis. As of 2026-12-21 it has been type-checked
  but not run on a device, because the APK could not be rebuilt (see the STATE-03
  evidence). The journey needs a debuggable build, since it seeds the project
  with `run-as`. It also refuses to run anywhere except an emulator, because it
  drives the whole device into memory pressure.
- The recovery scan reports leftovers but never removes them, so a directory
  that saw many deaths keeps every abandoned temporary until a cleanup pass
  exists.
- `MINT_TEST_STOP_AT` is a host-test switch on the `mint_headless` tool only; the
  Android build has no equivalent and needs none.

