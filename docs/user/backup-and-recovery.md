# Backup and recovery

Mint keeps authoritative user state in a versioned overlay next to an imported
copy, both in app-private storage. An uninstall or a storage failure loses them.
Two kinds of `.mintproj` files survive it:

- the **project file** in `Documents/Mint`, which Mint writes by itself and
  replaces after every session with changes. It holds the analysis too.
  [Projects and their files](projects.md) describes it;
- a **backup**, which you make at a moment and in a place of your choice. Mint
  never touches it again. It has no analysis, and Mint 0.9 can read it.

This page covers what a backup holds, what it refuses, and how recovery degrades
when the durable copy is stale.

Status of this page: `verified by reading the archive implementation and
documentation; device flow unverified here`.

## Make a backup

Project menu → **Back up complete project** → choose a destination in the storage
picker. Choose a new file. Mint checks available space for a temporary local
copy and finishes that archive before writing to the selected document. If the
storage provider runs out of space during transfer, the new document may be
incomplete and the saved project remains available.

A backup contains:

- `manifest.mint` — source identity, sizes and checksums, import configuration
  (raw architecture/base/entry or Mach-O slice), name and navigation;
- `input.bin` — the original imported bytes;
- `program.mint` — the authoritative overlay: symbols, comments, bookmarks,
  code/data decisions, function entries, types, prototypes, local bindings,
  patches;
- optionally `debug.metadata` and `external-debug.bin` — an explicitly imported
  external debug sidecar with its source/content identity binding.

Deliberately excluded: derived analysis (`program.mint.analysis`) and executable
plugins. Both are rebuilt or re-supplied; neither is authoritative.

Limits: 16 KiB manifest, 512 MiB input, 16 MiB Program, 128 MiB external debug
data.

**The archive holds the original binary and private research notes.** Choose a
trusted destination, not a public folder, if the input is sensitive.

## Restore a backup

On the start screen choose **Open file** and pick the backup; in the workspace,
**Restore project archive** does the same (**File → Restore Project…**). Restore:

1. rejects directory entries, duplicate names and any entry outside the allowed
   set;
2. enforces per-entry decompressed bounds;
3. checks the manifest versions, sizes and SHA-256 checksums;
4. if an external debug sidecar is present, re-checks its binding against the
   program identity;
5. validates the archive with the native Program before publishing anything;
6. publishes a **new independent project** with an atomic move.

A failure publishes nothing and leaves existing projects alone. There is no
overwrite mode: a restored project never replaces the one it came from. Restored
projects use the name from the archive, with a number when it is taken, and a
separate internal identifier. A file that belongs to a project of the list opens
that project instead of a second one.

An archive is a backup, not a trust boundary. The manifest is not signed, so a
tampered archive that also has matching checksums restores without complaint.
Checksums catch accidents, not an adversary.

## Manage saved projects

The start screen lists them. [Projects and their files](projects.md) explains how
to open, rename, copy, share and delete a project. Deleting removes the working
copy and the project file. Backups that you made and the original binary stay.

## Names from 0.9

Mint now reads many functions better than 0.9 did, so it has to find the local variables that you named there. It does this
when you open the project. The Log says how many names it carried over and in which functions some are missing:

```
names: 38 variable names saved by Mint 0.9, 37 carried over, 1 kept in the project but not shown,
because the variable was not found again: 0x3cbc0 (1)
```

A missing name belongs to a variable that Pseudo-C no longer has, or to a function that you patched after naming it. The list
of local variables still shows it, marked as stale; remove it there or name another variable.

Opening does not change the project file. Your next edit saves the names in the new form. 0.9 can still open the project
after that, but it lists the names as stale. Export a backup first if you want to go back.

A name, declaration or comment on a function that 0.9 began a few instructions too late moves to the start of the function.

## Recover after an interrupted session

Committed edits survive a crash because the overlay is written to a temporary
file, fsynced and atomically renamed. A failed save keeps the previous overlay
and reports a diagnostic; it never replaces the live model with a short file.

Limits you should know:

- Undo/redo is bound to the current session and 64 edits. It is not durable
  history. After a restart the current state is all you have.
- `revision` is a session invalidation counter, not a version history.
- Saves during the final moments of a process kill can be lost if the write did
  not complete. The previous successful save is intact.

## Recover from an invalid analysis cache

`program.mint.analysis` is derived. Delete it, or let reopen reject it, and Mint
runs full discovery while keeping every user edit. A missing, stale, truncated
or corrupt snapshot is a diagnostic, never data loss. The Log (Console in the
Ghidra-style windows) shows `mode=full|restored|incremental` and the reason.

If reopen still fails, the overlay is suspect rather than the cache: restore the
backup instead of hand-editing `program.mint`.

## Recover on another device or signature

The overlay is bound to the input and configuration fingerprint. To move work:

1. take the project file from `Documents/Mint`, or make a backup;
2. reinstall or install on the new device;
3. choose **Open file** and pick it — do not copy `files/projects/...` by hand
   unless you can preserve the whole tree and the app data path.

A differently signed build is a separate app: uninstall removes the old private
data. The files in `Documents/Mint` stay on the device, and the new installation
opens them with **Open file**.

## Recover from a lost backup

There is no cloud or account service. What remains is: a saved project in Mint
(if it still exists), its file in `Documents/Mint`, any previously exported
patched copy or JSON export
(read-only snapshots, no overlay), and `program.mint` for users who can read
app-private storage. Re-creating an overlay by hand is possible in principle
but not a supported workflow; expect to redo names, types and patches.

## What a backup does not carry

- Derived analysis, so the program is analysed again when a backup is opened. The
  project file in `Documents/Mint` has it.
- Executable plugins you installed; re-load them explicitly and re-trust them.
- Loaded signature/type libraries are carried inside the Program overlay; a
  library *file* you kept elsewhere is not.
- Session undo history.
- Anything you never saved: an edit in a project without a save is in memory
  only until committed.

See [Patch limitations](patch-limitations.md) for why an exported patched copy is
not a backup.
