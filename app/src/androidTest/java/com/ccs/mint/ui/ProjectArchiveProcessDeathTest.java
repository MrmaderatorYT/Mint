package com.ccs.mint.ui;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.net.Uri;
import android.os.Bundle;
import android.os.Process;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;
import com.ccs.mint.provider.FaultDocuments;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/** Two instrumentation launches per boundary: the first SIGKILLs its own
 * process at one named point of a backup, a restore or a patched-binary
 * export, the second runs in a new process and checks what that death left.
 * The real provider holds the destination and the archive in its own process,
 * so it outlives Mint.
 *
 * <p>{@code provider-death} kills the provider process instead, 64 KiB into the
 * transfer. Android then kills Mint as well when Mint still holds the
 * provider's descriptor ("depends on provider ... in dying proc",
 * {@link ApplicationExitInfo#REASON_DEPENDENCY_DIED}); if Mint saw the failure
 * and released the descriptor first, it reports it, records the message and
 * ends its own process, so both outcomes are verified in a new process.
 * Driven by app/src/androidTest/run_archive_process_death.sh. */
@RunWith(AndroidJUnit4.class)
public final class ProjectArchiveProcessDeathTest {
    /** Backup boundaries, in order; {@code partial} is 64 KiB into the destination write. */
    static final List<String> BACKUP = Arrays.asList("staging", "staged", "opened", "partial", "closed", "verified",
            "provider-death");
    /** Restore boundaries, in order. */
    static final List<String> RESTORE = Arrays.asList("manifest", "input", "validated", "prepared", "published",
            "provider-death");
    /** Patched-export boundaries into a new document, then 64 KiB into replacing
     * a document that already held {@link #PREVIOUS} bytes. */
    static final List<String> EXPORT = Arrays.asList("staged", "opened", "partial", "overwrite");
    private static final int PREVIOUS = 100 * 1024;
    private static final long PARTIAL = 64 * 1024;

    private static final class Launch {
        final String phase, point;
        final ArchiveFaultFixture fixture;
        final Path record;

        Launch(String phase) {
            Bundle arguments = InstrumentationRegistry.getArguments();
            assumeTrue(phase.equals(arguments.getString("mintArchivePhase")));
            String token = arguments.getString("mintRecoveryToken", "");
            assertTrue("An invocation-specific token is required", token.matches("[a-f0-9]{32}"));
            this.phase = phase;
            this.point = arguments.getString("mintArchivePoint", "");
            assertTrue("Unknown point " + point, point.startsWith("backup:") && BACKUP.contains(point.substring(7)) ||
                    point.startsWith("restore:") && RESTORE.contains(point.substring(8)) ||
                    point.startsWith("export:") && EXPORT.contains(point.substring(7)));
            Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
            this.fixture = new ArchiveFaultFixture(target.getCacheDir().toPath().resolve("mint-archive-death-" + token));
            this.record = fixture.root.resolve("record.properties");
        }

        boolean backup() { return point.startsWith("backup:"); }
        boolean export() { return point.startsWith("export:"); }
        boolean restore() { return point.startsWith("restore:"); }
        String step() { return point.substring(point.indexOf(':') + 1); }
        boolean providerDeath() { return step().equals("provider-death"); }
    }

    private static void store(Properties record, Path file, String comment) throws IOException {
        try (FileOutputStream output = new FileOutputStream(file.toFile())) {
            record.store(output, comment);
            output.getFD().sync();
        }
    }

    private static void die() {
        // SIGKILL: no finally block, no stream close, no cleanup runs.
        Process.killProcess(Process.myPid());
        throw new AssertionError("Android did not kill the process");
    }

    private static ProjectArchive.Checkpoint dieAt(String step) {
        return (stage, detail) -> {
            boolean reached;
            switch (step) {
                case "staging": reached = stage == ProjectArchive.Stage.STAGING_ENTRY && "input.bin".equals(detail); break;
                case "staged": reached = stage == ProjectArchive.Stage.STAGED; break;
                case "opened": reached = stage == ProjectArchive.Stage.DESTINATION_OPENED; break;
                case "closed": reached = stage == ProjectArchive.Stage.DESTINATION_CLOSED; break;
                case "verified": reached = stage == ProjectArchive.Stage.DESTINATION_VERIFIED; break;
                case "manifest": reached = stage == ProjectArchive.Stage.RESTORE_ENTRY && "manifest.mint".equals(detail); break;
                case "input": reached = stage == ProjectArchive.Stage.RESTORE_ENTRY && "input.bin".equals(detail); break;
                case "validated": reached = stage == ProjectArchive.Stage.RESTORE_VALIDATED; break;
                case "prepared": reached = stage == ProjectArchive.Stage.RESTORE_PREPARED; break;
                case "published": reached = stage == ProjectArchive.Stage.RESTORE_PUBLISHED; break;
                default: reached = false;
            }
            if (reached) die();
        };
    }

    private static byte[] previousExport() {
        byte[] bytes = new byte[PREVIOUS];
        new java.util.Random(0x0e1dL).nextBytes(bytes);
        return bytes;
    }

    /** The product's document destination, with a death after 64 KiB reached the provider. */
    private static ProjectArchive.Destination dyingAfterPartialWrite(ProjectArchive.Destination real) {
        return new ProjectArchive.Destination() {
            @Override public InputStream openRead() throws IOException { return real.openRead(); }
            @Override public boolean remove() { return real.remove(); }
            @Override public long available() { return real.available(); }
            @Override public OutputStream openWrite() throws IOException {
                return new FilterOutputStream(real.openWrite()) {
                    long written;
                    @Override public void write(byte[] data, int offset, int length) throws IOException {
                        out.write(data, offset, length);
                        written += length;
                        if (written >= PARTIAL) {
                            out.flush();
                            die();
                        }
                    }
                };
            }
        };
    }

    @Test public void dieAtBoundary() throws Exception {
        Launch launch = new Launch("die");
        ArchiveFaultFixture fixture = launch.fixture;
        Files.createDirectory(fixture.root);
        fixture.createSourceProject();
        Files.write(fixture.staging.resolve("unrelated.bin"), new byte[]{7});
        byte[] archive = fixture.archive();
        Properties record = new Properties();
        record.setProperty("pid", Integer.toString(Process.myPid()));
        record.setProperty("archive-length", Integer.toString(archive.length));
        record.setProperty("archive-sha256", ArchiveFaultFixture.sha256(archive));
        for (java.util.Map.Entry<String, String> file : ArchiveFaultFixture.authoritative(fixture.source).entrySet())
            record.setProperty("source-" + file.getKey(), file.getValue());
        byte[] previous = launch.export() && launch.step().equals("overwrite") ? previousExport() : new byte[0];
        if (launch.export()) {
            byte[] export = fixture.patchedExport();
            record.setProperty("export-length", Integer.toString(export.length));
            record.setProperty("export-sha256", ArchiveFaultFixture.sha256(export));
            record.setProperty("previous-sha256", ArchiveFaultFixture.sha256(previous));
        }
        Uri document = FaultDocuments.create(fixture.context, "death.mintproj", launch.restore() ? archive : previous);
        record.setProperty("document", document.toString());
        if (launch.providerDeath()) {
            record.setProperty("provider-pid", Integer.toString(FaultDocuments.providerPid(fixture.context)));
            FaultDocuments.arm(fixture.context, document,
                    launch.backup() ? FaultDocuments.DIE_WRITE : FaultDocuments.DIE_READ, PARTIAL);
        }
        store(record, launch.record, launch.point);

        if (launch.providerDeath()) {
            String message;
            try {
                if (launch.backup()) {
                    ProjectArchive.backup(fixture.source.toFile(), fixture.metadata(), fixture.staging.toFile(),
                            ProjectTransfer.document(fixture.context, document), new AtomicBoolean(),
                            ProjectArchive.Checkpoint.NONE);
                    message = null;
                } else {
                    WorkspaceViewModel.restoreArchive(fixture.context, document, new AtomicBoolean(),
                            ProjectArchive.Checkpoint.NONE);
                    message = null;
                }
            } catch (Exception failure) {
                message = launch.backup() ? ProjectTransfer.backupMessage(MintActivity.localized(fixture.context), failure)
                        : failure.getMessage();
            }
            // Mint is still alive: it released the provider's descriptor before
            // Android processed the provider's death.
            assertNotNull("a transfer through a dead provider reported success", message);
            record.setProperty("survived-message", message);
            store(record, launch.record, launch.point);
            die();
        }

        ProjectArchive.Checkpoint checkpoint = dieAt(launch.step());
        if (launch.export()) {
            // The workspace's patched export with the product's destination; the
            // partial and overwrite points die 64 KiB into writing it.
            ProjectArchive.Destination destination = ProjectTransfer.exportDocument(fixture.context, document);
            if (launch.step().equals("partial") || launch.step().equals("overwrite"))
                destination = dyingAfterPartialWrite(destination);
            try (MintSession session = fixture.openSource()) {
                DocumentExport.export(fixture.staging.toFile(), destination,
                        staged -> session.exportPatchedCopy(staged.getAbsolutePath()), new AtomicBoolean(), checkpoint);
            }
        } else if (launch.backup()) {
            ProjectArchive.Destination destination = ProjectTransfer.document(fixture.context, document);
            if (launch.step().equals("partial")) destination = dyingAfterPartialWrite(destination);
            ProjectArchive.backup(fixture.source.toFile(), fixture.metadata(), fixture.staging.toFile(),
                    destination, new AtomicBoolean(), checkpoint);
        } else {
            WorkspaceViewModel.restoreArchive(fixture.context, document, new AtomicBoolean(), checkpoint);
        }
        fail("The process outlived " + launch.point);
    }

    @Test public void verifyInNewProcess() throws Exception {
        Launch launch = new Launch("verify");
        ArchiveFaultFixture fixture = launch.fixture;
        assertTrue("The dying launch must record its fixture", Files.isRegularFile(launch.record));
        Properties record = new Properties();
        try (InputStream input = Files.newInputStream(launch.record)) { record.load(input); }
        Uri document = Uri.parse(record.getProperty("document"));
        // A transient grant does not outlive Mint's process (am instrument also
        // force-stops it); the user selects the document again, as here.
        FaultDocuments.grant(fixture.context, document);
        try {
            int previous = Integer.parseInt(record.getProperty("pid"));
            assertNotEquals("verification runs in a new process", previous, Process.myPid());
            ApplicationExitInfo exit = exitOf(previous);
            assertNotNull("Android recorded how the previous process ended", exit);
            android.util.Log.i("MintArchiveDeath", launch.point + " previous pid " + previous + " exit reason "
                    + exit.getReason() + " status " + exit.getStatus() + " (" + exit.getDescription() + ")"
                    + (record.getProperty("survived-message") == null ? "" : " survived: " + record.getProperty("survived-message")));
            if (launch.providerDeath()) {
                assertNotEquals("the provider process died and was restarted",
                        Integer.parseInt(record.getProperty("provider-pid")), FaultDocuments.providerPid(fixture.context));
                if (record.getProperty("survived-message") == null)
                    assertEquals(exit.toString(), ApplicationExitInfo.REASON_DEPENDENCY_DIED, exit.getReason());
                else
                    assertEquals(exit.toString(), ApplicationExitInfo.REASON_SIGNALED, exit.getReason());
            } else {
                assertEquals(exit.toString(), ApplicationExitInfo.REASON_SIGNALED, exit.getReason());
            }
            // The committed project is byte-identical and keeps every edit.
            java.util.Map<String, String> committed = ArchiveFaultFixture.authoritative(fixture.source);
            for (java.util.Map.Entry<String, String> file : committed.entrySet())
                assertEquals(file.getKey(), record.getProperty("source-" + file.getKey()), file.getValue());
            ArchiveFaultFixture.assertEdits(fixture.source);
            if (launch.export()) verifyExport(launch, fixture, record, document);
            else if (launch.backup()) verifyBackup(launch, fixture, record, document, committed);
            else verifyRestore(launch, fixture, record, document, committed);
        } finally {
            try { FaultDocuments.delete(fixture.context, document); }
            finally { fixture.cleanup(); }
        }
    }

    private static ApplicationExitInfo exitOf(int pid) throws InterruptedException {
        Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        ActivityManager manager = target.getSystemService(ActivityManager.class);
        long deadline = System.nanoTime() + 10_000_000_000L;
        do {
            for (ApplicationExitInfo exit : manager.getHistoricalProcessExitReasons(target.getPackageName(), pid, 0))
                if (exit.getPid() == pid) return exit;
            Thread.sleep(100);
        } while (System.nanoTime() < deadline);
        return null;
    }

    /** Provider death mid-backup: either Mint died with it and the torn copy stays
     * in the provider, or Mint reported the loss; the copy never restores. */
    private static void verifyBackupProviderDeath(ArchiveFaultFixture fixture, Properties record, Uri document,
                                                  Context localized) throws Exception {
        String survived = record.getProperty("survived-message");
        ProjectArchive.sweepBackupStaging(fixture.staging.toFile());
        assertEquals(0, fixture.stagedBackups().length);
        byte[] stored = FaultDocuments.stored(fixture.context, document);
        int length = Integer.parseInt(record.getProperty("archive-length"));
        if (survived != null) {
            String reason = localized.getString(R.string.ws_transfer_disconnected);
            assertTrue(survived, survived.equals(localized.getString(R.string.ws_backup_incomplete_removed, reason)) ||
                    survived.equals(localized.getString(R.string.ws_backup_incomplete_left, reason)));
            if (survived.equals(localized.getString(R.string.ws_backup_incomplete_removed, reason))) {
                assertNull("the reported removal happened", stored);
                return;
            }
        }
        assertNotNull(stored);
        assertEquals("the provider kept what it accepted before dying", PARTIAL, stored.length);
        assertTrue(stored.length < length);
        WorkspaceViewModel.State state = fixture.openThroughWorkspace(
                model -> model.importProjectArchive(fixture.context, document), null);
        assertEquals(WorkspaceViewModel.Phase.FAILED, state.phase);
        assertEquals(localized.getString(R.string.ws_restore_failed,
                localized.getString(R.string.ws_restore_incomplete)), state.message);
        assertArrayEquals(new String[0], fixture.storage());
    }

    private static void verifyBackup(Launch launch, ArchiveFaultFixture fixture, Properties record, Uri document,
                                     java.util.Map<String, String> committed) throws Exception {
        if (launch.providerDeath()) {
            verifyBackupProviderDeath(fixture, record, document, MintActivity.localized(fixture.context));
            return;
        }
        int step = BACKUP.indexOf(launch.step());
        // The death skipped the finally block: the private staged archive is
        // still there, and the next backup's sweep is what removes it.
        assertEquals(launch.point, 1, fixture.stagedBackups().length);
        assertEquals(1, ProjectArchive.sweepBackupStaging(fixture.staging.toFile()));
        assertEquals(0, fixture.stagedBackups().length);
        assertArrayEquals("the sweep touches only staged archives", new byte[]{7},
                Files.readAllBytes(fixture.staging.resolve("unrelated.bin")));

        byte[] stored = FaultDocuments.stored(fixture.context, document);
        assertNotNull("Mint cannot remove a destination after its own death", stored);
        int length = Integer.parseInt(record.getProperty("archive-length"));
        if (step < BACKUP.indexOf("partial")) {
            assertEquals(launch.point + ": nothing reaches the destination before it is written", 0, stored.length);
        } else if (step == BACKUP.indexOf("partial")) {
            assertTrue(launch.point + ": " + stored.length, stored.length >= PARTIAL && stored.length < length);
        } else {
            assertEquals(launch.point + ": closed means complete", length, stored.length);
        }

        Context localized = MintActivity.localized(fixture.context);
        AtomicReference<String> comment = new AtomicReference<>();
        WorkspaceViewModel.State state = fixture.openThroughWorkspace(
                model -> model.importProjectArchive(fixture.context, document), comment);
        if (step < BACKUP.indexOf("closed")) {
            // Detectably incomplete: never accepted as an archive.
            assertEquals(WorkspaceViewModel.Phase.FAILED, state.phase);
            assertEquals(localized.getString(R.string.ws_restore_failed,
                    localized.getString(R.string.ws_restore_incomplete)), state.message);
            assertArrayEquals("a refused destination creates no project and leaves no stage",
                    new String[0], fixture.storage());
        } else {
            // Complete and valid: it restores the committed project exactly.
            assertEquals(state.message, WorkspaceViewModel.Phase.READY, state.phase);
            assertEquals(ArchiveFaultFixture.NOTE, comment.get());
            String[] storage = fixture.storage();
            assertEquals(Arrays.toString(storage), 1, storage.length);
            assertEquals(committed, ArchiveFaultFixture.authoritative(fixture.projects().resolve(storage[0])));
        }
    }

    /** Mint died during a patched export: the committed project and source are
     * already checked byte-identical. Mint cannot remove or put back a document
     * after its own death; the next export sweeps the private leftovers, and a
     * retry through the product path replaces whatever the document holds. */
    private static void verifyExport(Launch launch, ArchiveFaultFixture fixture, Properties record, Uri document)
            throws Exception {
        boolean overwrite = launch.step().equals("overwrite");
        String[] left = fixture.stagedExports();
        assertEquals(launch.point + ": " + Arrays.toString(left), overwrite ? 2 : 1, left.length);
        for (String name : left) {
            assertTrue(name, name.endsWith(DocumentExport.STAGED) || overwrite && name.endsWith(DocumentExport.PREVIOUS));
            if (name.endsWith(DocumentExport.PREVIOUS))
                assertEquals("only the private copy still holds the previous file", record.getProperty("previous-sha256"),
                        ArchiveFaultFixture.sha256(Files.readAllBytes(fixture.staging.resolve(name))));
        }
        assertEquals(left.length, DocumentExport.sweep(fixture.staging.toFile()));
        assertArrayEquals(new String[0], fixture.stagedExports());
        assertArrayEquals("the sweep touches only export leftovers", new byte[]{7},
                Files.readAllBytes(fixture.staging.resolve("unrelated.bin")));

        byte[] expected = fixture.patchedExport();
        assertEquals(record.getProperty("export-sha256"), ArchiveFaultFixture.sha256(expected));
        byte[] stored = FaultDocuments.stored(fixture.context, document);
        assertNotNull("Mint cannot remove a destination after its own death", stored);
        switch (launch.step()) {
            case "staged":
                assertEquals("the document is untouched until the content is complete", 0, stored.length);
                break;
            case "opened":
                assertEquals("nothing reaches the document before it is written", 0, stored.length);
                break;
            default:
                // The torn document is a prefix of the export; for an overwrite the
                // previous content is gone from it (state-transactions.md section 6, "Document exports").
                assertEquals(launch.point, PARTIAL, stored.length);
                assertArrayEquals(Arrays.copyOf(expected, stored.length), stored);
                assertNotEquals(record.getProperty("previous-sha256"), ArchiveFaultFixture.sha256(stored));
                break;
        }
        try (MintSession session = fixture.openSource()) {
            ProjectTransfer.export(fixture.context, document, fixture.staging.toFile(),
                    staged -> session.exportPatchedCopy(staged.getAbsolutePath()), ProjectArchive.Checkpoint.NONE);
        }
        assertArrayEquals("the retry leaves exactly the export", expected, FaultDocuments.stored(fixture.context, document));
        assertArrayEquals(new String[0], fixture.stagedExports());
    }

    private static void verifyRestore(Launch launch, ArchiveFaultFixture fixture, Properties record, Uri document,
                                      java.util.Map<String, String> committed) throws Exception {
        int step = RESTORE.indexOf(launch.step());
        assertEquals("the archive document is only read", record.getProperty("archive-sha256"),
                ArchiveFaultFixture.sha256(FaultDocuments.stored(fixture.context, document)));
        String[] left = fixture.storage();
        String stage = null, journal = null, published = null;
        for (String name : left) {
            if (name.startsWith(ProjectArchive.RESTORE_STAGING_PREFIX) && name.endsWith(ProjectArchive.RESTORE_JOURNAL_SUFFIX)) journal = name;
            else if (name.startsWith(ProjectArchive.RESTORE_STAGING_PREFIX)) stage = name;
            else published = name;
        }
        String id = journal == null ? null : new String(Files.readAllBytes(fixture.projects().resolve(journal)),
                StandardCharsets.US_ASCII);
        if (launch.providerDeath()) {
            // Reading had not finished: never a journal, never a project; the
            // hidden stage stays only when Android killed Mint mid-read.
            String survived = record.getProperty("survived-message");
            if (survived != null) {
                Context localized = MintActivity.localized(fixture.context);
                assertEquals(localized.getString(R.string.ws_restore_failed,
                        localized.getString(R.string.ws_transfer_disconnected)), survived);
                assertArrayEquals("Mint cleaned its own stage", new String[0], left);
            }
            assertNull(Arrays.toString(left), journal);
            assertNull(Arrays.toString(left), published);
            assertTrue(Arrays.toString(left), left.length <= 1);
        } else if (step < RESTORE.indexOf("published")) {
            assertNotNull(launch.point + " leaves its hidden stage: " + Arrays.toString(left), stage);
            assertNull(launch.point + " published nothing: " + Arrays.toString(left), published);
            assertEquals(launch.point + " journals only once the project id is chosen",
                    step >= RESTORE.indexOf("prepared"), journal != null);
            assertEquals(launch.point + ": " + Arrays.toString(left),
                    step >= RESTORE.indexOf("prepared") ? 2 : 1, left.length);
        } else {
            assertNull(stage);
            assertNotNull(journal);
            assertEquals(id, published);
        }
        if (id != null) {
            assertEquals("settings exist before publication", ArchiveFaultFixture.NAME,
                    fixture.projectPreferences(id).getString("name", null));
            assertEquals(ArchiveFaultFixture.RAW.architecture, fixture.projectPreferences(id).getString("raw_arch", null));
        }

        // Without the sweep a leftover stage is never listed as a project.
        List<ProjectStore.SavedProject> listed = ProjectStore.listSavedProjects(fixture.context);
        assertEquals(published == null ? 0 : 1, listed.size());
        // The product listing sweeps first: stage and journal go, settings of an
        // id that was never published go, a published project and its settings stay.
        listed = ProjectStore.savedProjects(fixture.context);
        if (published == null) {
            assertEquals(0, listed.size());
            assertArrayEquals(new String[0], fixture.storage());
            if (id != null) assertFalse("abandoned settings are removed", fixture.projectPreferences(id).contains("name"));
        } else {
            assertEquals(1, listed.size());
            ProjectStore.SavedProject project = listed.get(0);
            assertEquals(published, project.id);
            assertEquals(ArchiveFaultFixture.NAME, project.name);
            assertTrue("a published restore is never half adopted", project.canOpen);
            assertArrayEquals(new String[]{published}, fixture.storage());
            assertEquals(committed, ArchiveFaultFixture.authoritative(fixture.projects().resolve(published)));
            AtomicReference<String> comment = new AtomicReference<>();
            final String reopened = published;
            WorkspaceViewModel.State state = fixture.openThroughWorkspace(
                    model -> model.openSavedProject(fixture.context, reopened), comment);
            assertEquals(state.message, WorkspaceViewModel.Phase.READY, state.phase);
            assertEquals(ArchiveFaultFixture.NAME, state.name);
            assertEquals(ArchiveFaultFixture.NOTE, comment.get());
            return;
        }
        // The interrupted restore leaves nothing behind that blocks a retry.
        AtomicReference<String> comment = new AtomicReference<>();
        WorkspaceViewModel.State retry = fixture.openThroughWorkspace(
                model -> model.importProjectArchive(fixture.context, document), comment);
        assertEquals(retry.message, WorkspaceViewModel.Phase.READY, retry.phase);
        assertEquals(ArchiveFaultFixture.NOTE, comment.get());
        String[] storage = fixture.storage();
        assertEquals(Arrays.toString(storage), 1, storage.length);
        assertEquals(committed, ArchiveFaultFixture.authoritative(fixture.projects().resolve(storage[0])));
    }
}
