# STATE-10 · Saved project management

The Welcome list displays the source or archive name, size of private project
files, status, and the modification date of the authoritative Program.
Opening a saved project alone changes its recency preference without changing
the displayed save date. The project actions include a confirmed delete.

| Requirement | Implementation and evidence |
| --- | --- |
| Names, size, state and save date | [WelcomeActivity](../../../../app/src/main/java/com/ccs/mint/ui/WelcomeActivity.java) localizes project status and formats the size and timestamp. [ProjectStore](../../../../app/src/main/java/com/ccs/mint/ui/ProjectStore.java) reads regular private project files without following links. `savedDateComesFromProgramAndSizeIncludesPrivateFilesOnly` verifies that the date comes from the Program rather than the input or cache, that an input-only project is distinct, and that linked files are excluded. |
| Import, duplicate and independent restore | Content identity and import mapping identify a normal import. Clones and restored archives have separate identities. `sameInputKeepsItsEditsWhileOtherMappingsAndClonesStayIndependent` checks identical input, a second mapping and an independent clone. `repeatedImportNeverOverwritesExistingProject` and `roundTripPreservesAllAuthoritativeBytesAndNavigation` cover archive behavior. |
| Delete | A pending or open workspace holds a lease until the native session closes. The confirmed action moves a single project directory to a private retired name before clearing files and preferences. Cleanup can remove a link itself without traversing it. `deletionWaitsForEveryWorkspaceAndKeepsOtherProjectsAndReferences` checks two leases, a separate project and linked paths. |
| Low storage and backup destination | Archive export checks available local staging space before opening the destination. It finishes the archive in temporary storage and checks a file URI's destination capacity when applicable. The write stream is opened only after the selected document is confirmed empty, so the transfer cannot truncate existing content through the normal backup flow. `archiveChecksSpaceAndNeverOpensNonemptyDestinationForWriting` covers the capacity boundary, an unreadable or populated destination and successful transfer. |

The saved-project workflow is documented in [Backup and recovery](../../../../docs/user/backup-and-recovery.md).

## Validation

Ran the Android Gradle JVM tests using the existing strict dependency
verification settings and the offline cache.

```bash
./gradlew :app:testDebugUnitTest --offline \
  --tests com.ccs.mint.ui.ProjectManagementTest \
  --tests com.ccs.mint.ui.ProjectArchiveTest
```

35 passed (4 project management, 31 archive). Zero failures and zero skips.
The fixtures exercise catalog file inspection, reference-counted removal,
safe path handling, duplicate imports, archive round trips and low storage.
The Android Java sources and localized resources compiled as prerequisites.

Device UI and storage provider behavior require separate device acceptance.
An arbitrary document provider may have a quota that it does not report, and
the available-space calculation is a point-in-time check. A provider error
during transfer can leave the new backup incomplete. The existing project
remains independent of that destination.
