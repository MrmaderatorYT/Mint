# Changelog

Mint is a preview. Every entry below is a preview release; the number says
nothing about production readiness. 1.0 is gated separately by
[the roadmap](../../now-to-production-roadmap.md) §16 and is not scheduled by a
version number.

Status of this page: `reconstructed`. No user-facing changelog was kept while
these versions shipped, so entries derive from the release commit, the
repository README as it stood, `update_0_4.md`, the
[0.6 baseline report](../../quality/releases/0.6-preview/report.md) and the
[known-issues register](../production/known-issues.md). Dates are tag dates.

## Unreleased

Towards 1.0, in progress — nothing here is released:

- Hardening campaigns, release builds and the release-candidate gates.

## 0.9 Preview — 2026-12-21

Tag `0.9-preview`. Roadmap phase B (integrity and correctness) closed; see the
[phase B gate report](../../quality/releases/phase-b/report.md).

- Project backups are verified end to end: an interrupted or truncated archive
  is refused on restore, a killed restore never leaves a half-adopted or
  phantom project, and provider failures (denied access, full destination,
  I/O errors, dropped bytes) report exactly what the destination holds.
- Patched-binary, Pseudo-C report and version-tracking exports stage the data
  first, sync and read back the written document, and restore a replaced
  file's previous content when the write fails.
- Saved edits survive a real Android low-memory kill, background, rotation and
  activity recreation; an unconfirmed dialog is discarded on restore.
- Native patched export publishes atomically on Android.
- Host builds detect sources changing during a build; the historical
  `fieldBase` crash was traced to such a mixed build and is now guarded.
- Project qualification baseline, defects register and per-cell support matrix
  with machine-checked statuses.
- User documentation (this tree).
- Annotation transfer against a second Program now previews every row with the
  confirming function pair and its evidence, separates conflicts (occupied
  target, ambiguous address with all candidates, duplicate destination,
  unproved identity) from applicable rows, and applies as one transaction with
  an undo receipt. Names and comments/bookmarks need a proved instruction;
  prototypes need both entries proved. Types and patches previously never
  transferred — they now do, only under their own proof: the whole-plan type
  library requires every confirmed entry proved, a patch an anchored neighbour
  and byte-identical original bytes. On an approximate pair a name is offered
  and taken only with `--accept-candidates`.

## 0.8 Preview — 2026-11-28

Tag `0.8-preview`. Development baseline for the 1.0 qualification.

- Host Capstone built as position-independent code.
- RISC-V A/F/D lifting, FMA, `fflags`/`frm`/`fcsr` handling and NaN boxing.
- ARM/Thumb VFP and integer NEON coverage with predicate preservation.
- AArch64 LSE and x86 LOCK atomic memory operations through IR/SSA.
- All-path reaching-store evidence; bounded transitive call memory effects and
  recursive SCC fixed points.
- AArch64 cross-call pointer/layout observations.
- PE32/PE32+ Microsoft RTTI/vtable evidence, PDB OMAPFROM and C13 source mapping.
- Headless JSON export status fix for missing functions (BLK-01).

## 0.7 Preview — 2026-11-22

Tag `0.7-preview`.

- Big-endian AArch64 ELF64 loading, analysis, DWARF, archives and patching.
- Batch runner with checkpoint/resume; comparison/version tracking;
  annotation merge tool.
- Trusted plugin SDK ABI2, isolated Android plugin command, external debugger
  (RSP/DAP) with explicit image mapping and module lists.

## 0.6 Preview — 2026-11-21

Tag `0.6-preview`. The measured baseline for production planning; see the
[baseline report](../../quality/releases/0.6-preview/report.md).

- Everything from 0.5 plus deterministic user boundaries, unwind/relocation
  function roots, dependency-scoped patch reanalysis.
- First complete production-contract and matrix draft; first corpus.
- Known at release: embedded revision did not match the tag (BLK-05).

## 0.5 Preview — 2026-11-15

Tag `0.5-preview`.

- Program overlay correctness, transactional edits, session undo/redo.
- Portable `.mintproj` archives, derived analysis snapshots, code/data listing,
  search and references.
- DWARF/PDB evidence, Itanium/Microsoft RTTI inventory, signature libraries.
- Lua scripting, headless DSL, patch assembler.

## 0.4 Preview — 2026-11-10 (untagged)

Version 0.4 shipped untagged; `update_0_4.md` is its record.

- MintIR with explicit flags, SSA, AST structuring, pseudo-C.
- Seven ISA modes, PE and Mach-O containers, explicit raw mappings.
- Type manager, widespread native coverage, early switch recovery.

## 0.3 Preview — 2026-10-04

Tag `0.3-preview`.

- Native reverse-engineering platform rather than a simulator, with GPL-3.0
  licensing and the Mint icon.

## 0.2 Preview — 2026-08-12

Tag `0.2-preview`.

- Whole-program views and broader lifter coverage.

## Version and build identity

`versionName` is `0.9 Preview`, `versionCode` 9, application id `com.ccs.mint`,
minimum API 26. Artifacts embed the source revision in
`META-INF/version-control-info.textproto`; the 0.9-preview artifact carries the
`0.9-preview` tag commit.

## Reading a changelog entry against support

A feature listed here can still be experimental or unsupported for your format.
Only the [support matrix](support-matrix.md) has statuses, and only its
`production` cells are required for 1.0.
