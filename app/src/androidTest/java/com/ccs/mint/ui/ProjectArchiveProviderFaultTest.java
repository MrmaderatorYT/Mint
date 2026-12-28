package com.ccs.mint.ui;

import android.content.Context;
import android.net.Uri;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.ccs.mint.provider.FaultDocuments;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.*;

/** Archive backup and restore through a real document provider in another
 * process: ContentResolver, Binder, URI grants and the provider's own file
 * descriptors. Each fault is followed by the user-visible message, the state
 * of the committed project, the provider's stored bytes and a clean retry. */
@RunWith(AndroidJUnit4.class)
public final class ProjectArchiveProviderFaultTest {
    private static final long QUARTER = 64 * 1024;
    /** The names in the folder of the user decide which name is free. */
    @Rule public final ProjectFolderRule folder = new ProjectFolderRule();
    private ArchiveFaultFixture fixture;
    private Context localized;
    private Map<String, String> committed;
    private final List<Uri> documents = new ArrayList<>();

    @Before public void setUp() throws Exception {
        Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        fixture = new ArchiveFaultFixture(Files.createTempDirectory(target.getCacheDir().toPath(), "archive-provider-"));
        fixture.createSourceProject();
        localized = MintActivity.localized(fixture.context);
        committed = ArchiveFaultFixture.authoritative(fixture.source);
    }

    @After public void tearDown() throws Exception {
        try {
            for (Uri document : documents) {
                try { FaultDocuments.delete(fixture.context, document); } catch (RuntimeException ignored) { }
            }
        } finally {
            fixture.cleanup();
        }
    }

    private Uri document(byte[] contents) {
        Uri document = FaultDocuments.create(fixture.context, "fault.mintproj", contents);
        documents.add(document);
        return document;
    }

    private void backup(Uri document) throws Exception {
        ProjectArchive.backup(fixture.source.toFile(), fixture.metadata(), fixture.staging.toFile(),
                ProjectTransfer.document(fixture.context, document), new AtomicBoolean(), ProjectArchive.Checkpoint.NONE);
    }

    private Exception backupFails(Uri document) {
        try {
            backup(document);
        } catch (Exception expected) {
            return expected;
        }
        throw new AssertionError("The faulted backup reported success");
    }

    private WorkspaceViewModel.State restore(Uri document) throws Exception {
        return fixture.openThroughWorkspace(model -> model.importProjectArchive(fixture.context, document), null);
    }

    /** Whatever failed, the committed project is exactly what it was and no
     * private staged archive is left behind. */
    private void assertProjectUntouched() throws Exception {
        assertEquals(committed, ArchiveFaultFixture.authoritative(fixture.source));
        assertEquals(0, fixture.stagedBackups().length);
    }

    private String failed(int reason) { return localized.getString(R.string.ws_backup_failed, localized.getString(reason)); }
    private String removed(int reason) { return localized.getString(R.string.ws_backup_incomplete_removed, localized.getString(reason)); }
    private String restoreFailed(int reason) { return localized.getString(R.string.ws_restore_failed, localized.getString(reason)); }

    private void assertRestoresCompletely(byte[] archive) throws Exception {
        Uri copy = document(archive);
        WorkspaceViewModel.State state = restore(copy);
        assertEquals(state.message, WorkspaceViewModel.Phase.READY, state.phase);
        assertEquals("the project is called like its file", "fault", state.name);
        String[] storage = fixture.storage();
        assertEquals(Arrays.toString(storage), 1, storage.length);
        assertTrue(storage[0].contains("-restored-") && storage[0].endsWith(ArchiveFaultFixture.RAW.projectSuffix()));
        assertEquals(committed, ArchiveFaultFixture.authoritative(fixture.projects().resolve(storage[0])));
        ArchiveFaultFixture.assertEdits(fixture.projects().resolve(storage[0]));
    }

    @Test public void backupThroughTheProviderIsCompleteVerifiedAndRestorable() throws Exception {
        Uri destination = document(new byte[0]);
        backup(destination);
        byte[] stored = FaultDocuments.stored(fixture.context, destination);
        assertNotNull(stored);
        assertTrue(stored.length > 3 * QUARTER);
        assertProjectUntouched();
        assertRestoresCompletely(stored);
    }

    @Test public void revokedDestinationIsDeniedBeforeAnythingIsWritten() throws Exception {
        Uri destination = document(new byte[0]);
        FaultDocuments.revoke(fixture.context, destination);
        Exception failure = backupFails(destination);
        assertTrue(String.valueOf(failure), failure instanceof SecurityException);
        assertEquals(ProjectTransfer.Failure.DENIED, ProjectTransfer.classify(failure));
        assertEquals(failed(R.string.ws_transfer_denied), ProjectTransfer.backupMessage(localized, failure));
        assertArrayEquals("Mint wrote nothing it could not access", new byte[0], FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
        FaultDocuments.grant(fixture.context, destination);
        backup(destination);
        assertRestoresCompletely(FaultDocuments.stored(fixture.context, destination));
    }

    @Test public void providerRefusingWritesIsDeniedAndTheDocumentIsLeftAlone() throws Exception {
        Uri destination = document(new byte[0]);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.DENY_WRITE, 0);
        Exception failure = backupFails(destination);
        assertFalse("nothing was written, so nothing is incomplete",
                failure instanceof ProjectArchive.IncompleteDestination);
        assertEquals(ProjectTransfer.Failure.DENIED, ProjectTransfer.classify(failure));
        assertEquals(failed(R.string.ws_transfer_denied), ProjectTransfer.backupMessage(localized, failure));
        assertArrayEquals("a document Mint never wrote is not removed", new byte[0],
                FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    @Test public void fullDestinationIsReportedAndThePartialDocumentRemoved() throws Exception {
        Uri destination = document(new byte[0]);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.FULL, QUARTER);
        Exception failure = backupFails(destination);
        assertTrue(String.valueOf(failure), failure instanceof ProjectArchive.IncompleteDestination);
        assertTrue(((ProjectArchive.IncompleteDestination) failure).removed);
        assertEquals(String.valueOf(failure.getCause()), ProjectTransfer.Failure.FULL, ProjectTransfer.classify(failure));
        assertEquals(removed(R.string.ws_transfer_full), ProjectTransfer.backupMessage(localized, failure));
        assertNull("the partial document is gone", FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    /** A provider that stops accepting data mid-transfer without dying (a lost
     * connection, an aborted upload). A provider process that dies instead takes
     * Mint with it, because Mint holds its descriptor: that case runs in
     * ProjectArchiveProcessDeathTest as backup:provider-death. */
    @Test public void providerFailureMidBackupIsReportedAndThePartialDocumentRemoved() throws Exception {
        Uri destination = document(new byte[0]);
        int before = FaultDocuments.providerPid(fixture.context);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.FAIL_WRITE, QUARTER);
        Exception failure = backupFails(destination);
        assertEquals("the provider stayed up", before, FaultDocuments.providerPid(fixture.context));
        assertTrue(String.valueOf(failure), failure instanceof ProjectArchive.IncompleteDestination);
        assertEquals(String.valueOf(failure.getCause()), ProjectTransfer.Failure.DISCONNECTED, ProjectTransfer.classify(failure));
        assertTrue(((ProjectArchive.IncompleteDestination) failure).removed);
        assertEquals(removed(R.string.ws_transfer_disconnected), ProjectTransfer.backupMessage(localized, failure));
        assertNull(FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    @Test public void providerThatKeepsOnlyAPrefixFailsTheReadBack() throws Exception {
        Uri destination = document(new byte[0]);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.DROP_WRITE, QUARTER);
        Exception failure = backupFails(destination);
        assertTrue(String.valueOf(failure), failure instanceof ProjectArchive.IncompleteDestination);
        assertTrue(String.valueOf(failure.getCause()), failure.getCause() instanceof ProjectArchive.DestinationMismatch);
        assertEquals(removed(R.string.ws_transfer_not_kept), ProjectTransfer.backupMessage(localized, failure));
        assertNull(FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    @Test public void revokedArchiveIsDeniedAndCreatesNoProject() throws Exception {
        byte[] archive = fixture.archive();
        Uri source = document(archive);
        FaultDocuments.revoke(fixture.context, source);
        WorkspaceViewModel.State state = restore(source);
        assertEquals(WorkspaceViewModel.Phase.FAILED, state.phase);
        assertEquals(restoreFailed(R.string.ws_transfer_denied), state.message);
        assertArrayEquals(new String[0], fixture.storage());
        assertArrayEquals(archive, FaultDocuments.stored(fixture.context, source));
        assertProjectUntouched();
        FaultDocuments.grant(fixture.context, source);
        assertEquals(WorkspaceViewModel.Phase.READY, restore(source).phase);
    }

    @Test public void providerFailureMidRestoreCreatesNoProjectAndTheRetryRestores() throws Exception {
        byte[] archive = fixture.archive();
        Uri source = document(archive);
        int before = FaultDocuments.providerPid(fixture.context);
        FaultDocuments.arm(fixture.context, source, FaultDocuments.FAIL_READ, QUARTER);
        WorkspaceViewModel.State state = restore(source);
        assertEquals("the provider stayed up", before, FaultDocuments.providerPid(fixture.context));
        assertEquals(WorkspaceViewModel.Phase.FAILED, state.phase);
        assertEquals(restoreFailed(R.string.ws_transfer_disconnected), state.message);
        assertArrayEquals("no project and no stage", new String[0], fixture.storage());
        assertArrayEquals(archive, FaultDocuments.stored(fixture.context, source));
        assertProjectUntouched();
        FaultDocuments.disarm(fixture.context, source);
        AtomicReference<String> comment = new AtomicReference<>();
        WorkspaceViewModel.State retry = fixture.openThroughWorkspace(
                model -> model.importProjectArchive(fixture.context, source), comment);
        assertEquals(retry.message, WorkspaceViewModel.Phase.READY, retry.phase);
        assertEquals(ArchiveFaultFixture.NOTE, comment.get());
    }

    @Test public void archiveThatEndsAtItsCentralDirectoryIsIncomplete() throws Exception {
        byte[] archive = fixture.archive();
        int end = archive.length - 22;
        long central = (archive[end + 16] & 255L) | ((archive[end + 17] & 255L) << 8) |
                ((archive[end + 18] & 255L) << 16) | ((archive[end + 19] & 255L) << 24);
        Uri source = document(archive);
        // Every member arrives whole and verified; only the end records are missing.
        FaultDocuments.arm(fixture.context, source, FaultDocuments.EOF_READ, central);
        WorkspaceViewModel.State state = restore(source);
        assertEquals(WorkspaceViewModel.Phase.FAILED, state.phase);
        assertEquals(restoreFailed(R.string.ws_restore_incomplete), state.message);
        assertArrayEquals(new String[0], fixture.storage());
        FaultDocuments.disarm(fixture.context, source);
        assertRestoresCompletely(archive);
    }
}
