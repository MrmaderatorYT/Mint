package com.ccs.mint.ui;

import android.content.Context;
import android.net.Uri;
import android.os.Build;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;
import com.ccs.mint.provider.FaultDocuments;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/** The patched-binary export, and the text exports that share its transfer
 * policy, through a real document provider in another process. Each case
 * checks the user-visible message, what the provider stored, that the
 * committed project and source are byte-identical, that no private staging
 * is left, and where it applies a clean retry. */
@RunWith(AndroidJUnit4.class)
public final class PatchedExportProviderFaultTest {
    private static final long QUARTER = 64 * 1024;
    private ArchiveFaultFixture fixture;
    private Context localized;
    private Map<String, String> committed;
    private MintSession session;
    private byte[] expected;
    private final List<Uri> documents = new ArrayList<>();

    @Before public void setUp() throws Exception {
        Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        fixture = new ArchiveFaultFixture(Files.createTempDirectory(target.getCacheDir().toPath(), "export-provider-"));
        fixture.createSourceProject();
        localized = MintActivity.localized(fixture.context);
        committed = ArchiveFaultFixture.authoritative(fixture.source);
        session = fixture.openSource();
        expected = fixture.patchedExport(session);
        assertTrue("the export spans several 64 KiB writes", expected.length > 3 * QUARTER);
    }

    @After public void tearDown() throws Exception {
        try {
            if (session != null) session.close();
            for (Uri document : documents) {
                try { FaultDocuments.delete(fixture.context, document); } catch (RuntimeException ignored) { }
            }
        } finally {
            fixture.cleanup();
        }
    }

    private Uri document(byte[] contents) {
        Uri document = FaultDocuments.create(fixture.context, "fault-patched.bin", contents);
        documents.add(document);
        return document;
    }

    private static byte[] noise(int length, long seed) {
        byte[] bytes = new byte[length];
        new Random(seed).nextBytes(bytes);
        return bytes;
    }

    /** The workspace's patched export: the native exporter writes the staged copy. */
    private void export(Uri document) throws Exception {
        ProjectTransfer.export(fixture.context, document, fixture.staging.toFile(),
                staged -> session.exportPatchedCopy(staged.getAbsolutePath()), ProjectArchive.Checkpoint.NONE);
    }

    private DocumentExport.Failed exportFails(Uri document) {
        try {
            export(document);
        } catch (DocumentExport.Failed expected) {
            return expected;
        } catch (Exception other) {
            throw new AssertionError("Every export failure says what the file holds", other);
        }
        throw new AssertionError("The faulted export reported success");
    }

    private String message(int reason, int outcome) {
        return localized.getString(R.string.ws_export_failed, localized.getString(reason), localized.getString(outcome));
    }

    private void assertProjectUntouched() throws Exception {
        assertEquals(committed, ArchiveFaultFixture.authoritative(fixture.source));
        assertArrayEquals("no private export staging is left", new String[0], fixture.stagedExports());
    }

    @Test public void patchedExportThroughTheProviderIsVerifiedAndExact() throws Exception {
        Uri destination = document(new byte[0]);
        export(destination);
        assertArrayEquals(expected, FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    @Test public void revokedDestinationIsDeniedBeforeAnythingIsWritten() throws Exception {
        Uri destination = document(new byte[0]);
        FaultDocuments.revoke(fixture.context, destination);
        DocumentExport.Failed failure = exportFails(destination);
        assertEquals(DocumentExport.Left.UNCHANGED, failure.left);
        assertEquals(ProjectTransfer.Failure.DENIED, ProjectTransfer.classify(failure));
        assertEquals(message(R.string.ws_transfer_denied, R.string.ws_export_unchanged),
                ProjectTransfer.exportMessage(localized, R.string.ws_export_failed, failure));
        assertArrayEquals(new byte[0], FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
        FaultDocuments.grant(fixture.context, destination);
        export(destination);
        assertArrayEquals(expected, FaultDocuments.stored(fixture.context, destination));
    }

    @Test public void providerRefusingWritesLeavesAnExistingFileIntact() throws Exception {
        byte[] previous = noise(100 * 1024, 1);
        Uri destination = document(previous);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.DENY_WRITE, 0);
        DocumentExport.Failed failure = exportFails(destination);
        assertEquals(DocumentExport.Left.UNCHANGED, failure.left);
        assertEquals(message(R.string.ws_transfer_denied, R.string.ws_export_unchanged),
                ProjectTransfer.exportMessage(localized, R.string.ws_export_failed, failure));
        assertArrayEquals("refused before truncation", previous, FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    @Test public void fullDestinationRemovesTheNewPartialFile() throws Exception {
        Uri destination = document(new byte[0]);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.FULL, QUARTER);
        DocumentExport.Failed failure = exportFails(destination);
        assertEquals(DocumentExport.Left.REMOVED, failure.left);
        assertEquals(String.valueOf(failure.getCause()), ProjectTransfer.Failure.FULL, ProjectTransfer.classify(failure));
        assertEquals(message(R.string.ws_transfer_full, R.string.ws_export_removed),
                ProjectTransfer.exportMessage(localized, R.string.ws_export_failed, failure));
        assertNull("the partial file is gone", FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    @Test public void providerFailureMidExportRemovesTheNewPartialFile() throws Exception {
        Uri destination = document(new byte[0]);
        int before = FaultDocuments.providerPid(fixture.context);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.FAIL_WRITE, QUARTER);
        DocumentExport.Failed failure = exportFails(destination);
        assertEquals("the provider stayed up", before, FaultDocuments.providerPid(fixture.context));
        assertEquals(DocumentExport.Left.REMOVED, failure.left);
        assertEquals(String.valueOf(failure.getCause()), ProjectTransfer.Failure.DISCONNECTED, ProjectTransfer.classify(failure));
        assertEquals(message(R.string.ws_transfer_disconnected, R.string.ws_export_removed),
                ProjectTransfer.exportMessage(localized, R.string.ws_export_failed, failure));
        assertNull(FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    @Test public void providerThatKeepsOnlyAPrefixFailsTheReadBack() throws Exception {
        Uri destination = document(new byte[0]);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.DROP_WRITE, QUARTER);
        DocumentExport.Failed failure = exportFails(destination);
        assertEquals(DocumentExport.Left.REMOVED, failure.left);
        assertTrue(String.valueOf(failure.getCause()), failure.getCause() instanceof ProjectArchive.DestinationMismatch);
        assertEquals(message(R.string.ws_transfer_not_kept, R.string.ws_export_removed),
                ProjectTransfer.exportMessage(localized, R.string.ws_export_failed, failure));
        assertNull(FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    /** Why the export opens with "wt": on Android 10 and later a provider that
     * serves its own file opens "w" without O_TRUNC, so a shorter export over a
     * longer file would keep the old tail. */
    @Test public void aPlainWriteKeepsTheOldTailOnThisPlatform() throws Exception {
        assumeTrue(Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q);
        byte[] previous = noise(300 * 1024, 2);
        Uri destination = document(previous);
        try (OutputStream output = fixture.context.getContentResolver().openOutputStream(destination, "w")) {
            output.write(new byte[]{1, 2, 3, 4});
        }
        byte[] stored = FaultDocuments.stored(fixture.context, destination);
        assertEquals(previous.length, stored.length);
        assertArrayEquals(new byte[]{1, 2, 3, 4}, Arrays.copyOf(stored, 4));
    }

    @Test public void replacingALongerExistingFileLeavesExactlyTheExport() throws Exception {
        byte[] previous = noise(300 * 1024, 3);
        assertTrue(previous.length > expected.length);
        Uri destination = document(previous);
        export(destination);
        assertArrayEquals("no tail of the previous file stays", expected, FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
    }

    @Test public void fullDestinationDuringAReplacementPutsThePreviousFileBack() throws Exception {
        byte[] previous = noise(4096, 4);
        Uri destination = document(previous);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.FULL, QUARTER);
        DocumentExport.Failed failure = exportFails(destination);
        assertEquals(DocumentExport.Left.RESTORED, failure.left);
        assertEquals(ProjectTransfer.Failure.FULL, ProjectTransfer.classify(failure));
        assertEquals(message(R.string.ws_transfer_full, R.string.ws_export_restored),
                ProjectTransfer.exportMessage(localized, R.string.ws_export_failed, failure));
        assertArrayEquals("the previous file is back, verified", previous, FaultDocuments.stored(fixture.context, destination));
        assertProjectUntouched();
        FaultDocuments.disarm(fixture.context, destination);
        export(destination);
        assertArrayEquals(expected, FaultDocuments.stored(fixture.context, destination));
    }

    @Test public void replacementThatCannotBePutBackIsReportedAndNeverDeleted() throws Exception {
        byte[] previous = noise(100 * 1024, 5);
        Uri destination = document(previous);
        FaultDocuments.arm(fixture.context, destination, FaultDocuments.FAIL_WRITE, QUARTER);
        DocumentExport.Failed failure = exportFails(destination);
        assertEquals(DocumentExport.Left.OVERWRITTEN, failure.left);
        assertEquals(ProjectTransfer.Failure.DISCONNECTED, ProjectTransfer.classify(failure));
        assertEquals(message(R.string.ws_transfer_disconnected, R.string.ws_export_overwritten),
                ProjectTransfer.exportMessage(localized, R.string.ws_export_failed, failure));
        byte[] stored = FaultDocuments.stored(fixture.context, destination);
        assertNotNull("a file that held data is never deleted", stored);
        assertEquals("the put-back also stopped at the fault", QUARTER, stored.length);
        assertArrayEquals(Arrays.copyOf(previous, (int) QUARTER), stored);
        assertProjectUntouched();
        FaultDocuments.disarm(fixture.context, destination);
        export(destination);
        assertArrayEquals(expected, FaultDocuments.stored(fixture.context, destination));
    }

    /** The pseudo-C report and the version-tracking pairs write through the same
     * helper; only what produces the staged file differs. */
    @Test public void textReportUsesTheSamePolicy() throws Exception {
        StringBuilder text = new StringBuilder();
        for (int line = 0; line < 4000; line++) text.append("/* pseudo-C */\nuint64_t archive_fault_entry(void) { return ").append(line).append("; }\n");
        byte[] report = text.toString().getBytes(StandardCharsets.UTF_8);
        assertTrue(report.length > QUARTER);
        DocumentExport.Producer producer = staged -> Files.write(staged.toPath(), report, StandardOpenOption.CREATE_NEW);
        Uri dropped = document(new byte[0]);
        FaultDocuments.arm(fixture.context, dropped, FaultDocuments.DROP_WRITE, QUARTER);
        DocumentExport.Failed failure = assertThrows(DocumentExport.Failed.class, () -> ProjectTransfer.export(
                fixture.context, dropped, fixture.staging.toFile(), producer, ProjectArchive.Checkpoint.NONE));
        assertEquals(DocumentExport.Left.REMOVED, failure.left);
        assertEquals(localized.getString(R.string.ws_tracking_save_failed, localized.getString(R.string.ws_transfer_not_kept),
                        localized.getString(R.string.ws_export_removed)),
                ProjectTransfer.exportMessage(localized, R.string.ws_tracking_save_failed, failure));
        assertNull(FaultDocuments.stored(fixture.context, dropped));
        Uri replaced = document(noise(400 * 1024, 6));
        ProjectTransfer.export(fixture.context, replaced, fixture.staging.toFile(), producer, ProjectArchive.Checkpoint.NONE);
        assertArrayEquals(report, FaultDocuments.stored(fixture.context, replaced));
        assertProjectUntouched();
    }
}
