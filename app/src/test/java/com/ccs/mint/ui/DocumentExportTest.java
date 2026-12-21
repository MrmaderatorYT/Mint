package com.ccs.mint.ui;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

import static org.junit.Assert.*;

/** The document export policy (state-transactions.md section 6, "Document exports") against a
 * destination in a plain file with switchable provider behaviour. */
public class DocumentExportTest {
    private Path directory, staging;

    @Before public void setUp() throws Exception {
        directory = Files.createTempDirectory("mint-document-export");
        staging = Files.createDirectory(directory.resolve("staging"));
    }

    @After public void tearDown() throws Exception {
        try (Stream<Path> paths = Files.walk(directory)) {
            for (Path path : (Iterable<Path>) paths.sorted(Comparator.reverseOrder())::iterator) Files.delete(path);
        }
    }

    /** Opens with truncation, like the "wt" the product uses. Faults apply to
     * every write stream, the way an armed provider fault does. */
    private static class FileDestination implements ProjectArchive.Destination {
        final Path file;
        long failAfter = -1, keepOnly = -1;
        int failingWrites = Integer.MAX_VALUE;
        boolean removable = true, refuseWrites;
        int removals, writers;

        FileDestination(Path file) { this.file = file; }

        @Override public InputStream openRead() throws IOException { return Files.newInputStream(file); }

        @Override public OutputStream openWrite() throws IOException {
            if (refuseWrites) throw new SecurityException("write grant revoked");
            final boolean faulty = writers++ < failingWrites;
            return new FilterOutputStream(Files.newOutputStream(file)) {
                long written;
                @Override public void write(int value) throws IOException { write(new byte[]{(byte) value}, 0, 1); }
                @Override public void write(byte[] data, int offset, int length) throws IOException {
                    if (faulty && failAfter >= 0 && written + length > failAfter) {
                        int fits = (int) Math.max(0, failAfter - written);
                        out.write(data, offset, fits);
                        written += fits;
                        throw new IOException("write failed: ENOSPC (No space left on device)");
                    }
                    int kept = !faulty || keepOnly < 0 ? length : (int) Math.max(0, Math.min(length, keepOnly - written));
                    out.write(data, offset, kept);
                    written += length;
                }
            };
        }

        @Override public boolean remove() {
            removals++;
            try { return removable && Files.deleteIfExists(file); } catch (IOException failure) { return false; }
        }

        @Override public long available() { return -1; }
    }

    private static byte[] bytes(int length, long seed) {
        byte[] data = new byte[length];
        new Random(seed).nextBytes(data);
        return data;
    }

    private FileDestination destination(byte[] contents) throws Exception {
        Path file = directory.resolve("export-" + java.util.UUID.randomUUID() + ".bin");
        Files.write(file, contents);
        return new FileDestination(file);
    }

    private static DocumentExport.Producer producing(byte[] content) {
        return staged -> Files.write(staged.toPath(), content, java.nio.file.StandardOpenOption.CREATE_NEW);
    }

    private void export(FileDestination destination, byte[] content, ProjectArchive.Checkpoint checkpoint)
            throws Exception {
        DocumentExport.export(staging.toFile(), destination, producing(content), new AtomicBoolean(), checkpoint);
    }

    private DocumentExport.Failed fails(FileDestination destination, byte[] content) {
        return assertThrows(DocumentExport.Failed.class,
                () -> export(destination, content, ProjectArchive.Checkpoint.NONE));
    }

    private List<String> staged() throws Exception {
        try (Stream<Path> paths = Files.list(staging)) {
            List<String> names = new ArrayList<>();
            paths.forEach(path -> names.add(path.getFileName().toString()));
            names.sort(null);
            return names;
        }
    }

    @Test public void aNewDocumentReceivesOnlyAVerifiedCompleteCopy() throws Exception {
        byte[] content = bytes(200_000, 1);
        FileDestination destination = destination(new byte[0]);
        List<String> stages = new ArrayList<>();
        export(destination, content, (stage, detail) -> {
            stages.add(stage.name());
            if (stage == ProjectArchive.Stage.STAGED) {
                assertTrue(detail.startsWith(DocumentExport.PREFIX) && detail.endsWith(DocumentExport.STAGED));
                assertEquals("the destination is untouched until the content is complete", 0, Files.size(destination.file));
                assertEquals("a running export keeps its staged file", 0, DocumentExport.sweep(staging.toFile()));
            }
        });
        assertEquals(Arrays.asList("STAGED", "DESTINATION_OPENED", "DESTINATION_CLOSED", "DESTINATION_VERIFIED"), stages);
        assertArrayEquals(content, Files.readAllBytes(destination.file));
        assertEquals(1, destination.writers);
        assertEquals(0, destination.removals);
        assertEquals("nothing private stays", List.of(), staged());
    }

    @Test public void aFailedProducerNeverOpensTheDocument() throws Exception {
        FileDestination destination = destination(new byte[]{5, 6});
        DocumentExport.Failed failure = assertThrows(DocumentExport.Failed.class, () -> DocumentExport.export(
                staging.toFile(), destination, staged -> { throw new IOException("export transaction: write export: EIO"); },
                new AtomicBoolean(), ProjectArchive.Checkpoint.NONE));
        assertEquals(DocumentExport.Left.UNCHANGED, failure.left);
        assertEquals(0, destination.writers);
        assertArrayEquals(new byte[]{5, 6}, Files.readAllBytes(destination.file));
        assertEquals(List.of(), staged());
    }

    @Test public void aRefusedWriteLeavesEvenAnOccupiedDocumentAlone() throws Exception {
        byte[] previous = bytes(5000, 2);
        FileDestination destination = destination(previous);
        destination.refuseWrites = true;
        DocumentExport.Failed failure = fails(destination, bytes(100, 3));
        assertEquals(DocumentExport.Left.UNCHANGED, failure.left);
        assertTrue(failure.getCause() instanceof SecurityException);
        assertEquals(0, destination.removals);
        assertArrayEquals(previous, Files.readAllBytes(destination.file));
        assertEquals(List.of(), staged());
    }

    @Test public void aFullNewDocumentIsRemoved() throws Exception {
        FileDestination destination = destination(new byte[0]);
        destination.failAfter = 70_000;
        DocumentExport.Failed failure = fails(destination, bytes(200_000, 4));
        assertEquals(DocumentExport.Left.REMOVED, failure.left);
        assertTrue(failure.getCause().getMessage().contains("ENOSPC"));
        assertFalse(Files.exists(destination.file));
        assertEquals(List.of(), staged());
    }

    @Test public void aTornNewDocumentThatCannotBeRemovedIsReported() throws Exception {
        FileDestination destination = destination(new byte[0]);
        destination.failAfter = 70_000;
        destination.removable = false;
        DocumentExport.Failed failure = fails(destination, bytes(200_000, 5));
        assertEquals(DocumentExport.Left.INCOMPLETE, failure.left);
        assertEquals(70_000, Files.size(destination.file));
    }

    @Test public void silentlyDroppedBytesFailTheReadBackAndTheDocumentIsRemoved() throws Exception {
        FileDestination destination = destination(new byte[0]);
        destination.keepOnly = 64;
        DocumentExport.Failed failure = fails(destination, bytes(200_000, 6));
        assertEquals(DocumentExport.Left.REMOVED, failure.left);
        assertTrue(String.valueOf(failure.getCause()), failure.getCause() instanceof ProjectArchive.DestinationMismatch);
        assertFalse(Files.exists(destination.file));
    }

    @Test public void cancellingAfterOpeningRemovesTheNewDocument() throws Exception {
        FileDestination destination = destination(new byte[0]);
        AtomicBoolean cancel = new AtomicBoolean();
        DocumentExport.Failed failure = assertThrows(DocumentExport.Failed.class, () -> DocumentExport.export(
                staging.toFile(), destination, producing(bytes(200_000, 7)), cancel, (stage, detail) -> {
                    if (stage == ProjectArchive.Stage.DESTINATION_OPENED) cancel.set(true);
                }));
        assertEquals(DocumentExport.Left.REMOVED, failure.left);
        assertFalse(Files.exists(destination.file));
    }

    @Test public void anOccupiedDocumentIsReplacedExactlyWhenTheExportSucceeds() throws Exception {
        byte[] previous = bytes(300_000, 8), content = bytes(200_000, 9);
        FileDestination destination = destination(previous);
        List<String> stages = new ArrayList<>();
        export(destination, content, (stage, detail) -> {
            stages.add(stage.name());
            if (stage == ProjectArchive.Stage.PREVIOUS_KEPT) {
                assertArrayEquals("the private copy is the previous content", previous,
                        Files.readAllBytes(staging.resolve(detail)));
                assertArrayEquals("the document is untouched until it is opened", previous,
                        Files.readAllBytes(destination.file));
            }
        });
        assertEquals(Arrays.asList("STAGED", "PREVIOUS_KEPT", "DESTINATION_OPENED", "DESTINATION_CLOSED",
                "DESTINATION_VERIFIED"), stages);
        assertArrayEquals("no tail of the longer previous content stays", content, Files.readAllBytes(destination.file));
        assertEquals(0, destination.removals);
        assertEquals(List.of(), staged());
    }

    @Test public void aFailedOverwritePutsThePreviousContentBack() throws Exception {
        byte[] previous = bytes(5000, 10);
        FileDestination destination = destination(previous);
        destination.failAfter = 70_000;
        DocumentExport.Failed failure = fails(destination, bytes(200_000, 11));
        assertEquals(DocumentExport.Left.RESTORED, failure.left);
        assertTrue(failure.getCause().getMessage().contains("ENOSPC"));
        assertEquals("a document that held data is never removed", 0, destination.removals);
        assertEquals("the export, then the put-back", 2, destination.writers);
        assertArrayEquals(previous, Files.readAllBytes(destination.file));
        assertEquals(List.of(), staged());
    }

    @Test public void anOverwriteWhosePutBackFailsIsReportedAndNeverRemoved() throws Exception {
        byte[] previous = bytes(100_000, 12);
        FileDestination destination = destination(previous);
        destination.failAfter = 70_000;
        DocumentExport.Failed failure = fails(destination, bytes(200_000, 13));
        assertEquals(DocumentExport.Left.OVERWRITTEN, failure.left);
        assertEquals(1, failure.getCause().getSuppressed().length);
        assertEquals(0, destination.removals);
        assertTrue(Files.exists(destination.file));
        assertEquals(List.of(), staged());
    }

    @Test public void anOverwriteThatTheProviderDropsIsPutBackAndVerified() throws Exception {
        byte[] previous = bytes(5000, 14);
        FileDestination destination = destination(previous);
        destination.keepOnly = 64;
        destination.failingWrites = 1;
        DocumentExport.Failed failure = fails(destination, bytes(200_000, 15));
        assertEquals(DocumentExport.Left.RESTORED, failure.left);
        assertTrue(failure.getCause() instanceof ProjectArchive.DestinationMismatch);
        assertArrayEquals(previous, Files.readAllBytes(destination.file));
    }

    @Test public void aPutBackThatTheProviderDropsIsNotReportedAsRestored() throws Exception {
        FileDestination destination = destination(bytes(5000, 16));
        destination.keepOnly = 64;
        DocumentExport.Failed failure = fails(destination, bytes(200_000, 17));
        assertEquals(DocumentExport.Left.OVERWRITTEN, failure.left);
        assertEquals(64, Files.size(destination.file));
    }

    @Test public void sweepRemovesOnlyWhatDeadExportsLeft() throws Exception {
        for (String name : new String[]{"mint-export-a.staged", "mint-export-a.previous",
                "mint-export-b.staged.tmp.Xy12Zq", "mint-export-1.bin", "mint-project-1.mintproj", "unrelated.staged"})
            Files.write(staging.resolve(name), new byte[]{1});
        assertEquals(3, DocumentExport.sweep(staging.toFile()));
        assertEquals(Arrays.asList("mint-export-1.bin", "mint-project-1.mintproj", "unrelated.staged"), staged());
    }

    @Test public void aRunningExportKeepsItsPreviousCopyAndNativeTemporary() throws Exception {
        FileDestination destination = destination(bytes(5000, 18));
        export(destination, bytes(1000, 19), (stage, detail) -> {
            if (stage != ProjectArchive.Stage.PREVIOUS_KEPT) return;
            String token = detail.substring(0, detail.length() - DocumentExport.PREVIOUS.length());
            Files.write(staging.resolve(token + DocumentExport.STAGED + ".tmp.Ab12Cd"), new byte[]{2});
            assertEquals(0, DocumentExport.sweep(staging.toFile()));
            Files.delete(staging.resolve(token + DocumentExport.STAGED + ".tmp.Ab12Cd"));
        });
        assertEquals(List.of(), staged());
    }

    @Test public void notEnoughPrivateSpaceForThePreviousCopyTouchesNothing() throws Exception {
        // Mint's storage with room for 10 000 bytes beyond the reserve.
        java.io.File tight = new java.io.File(staging.toString()) {
            @Override public long getUsableSpace() { return DocumentExport.RESERVE + 10_000; }
        };
        byte[] previous = bytes(20_000, 20);
        FileDestination destination = destination(previous);
        DocumentExport.Failed failure = assertThrows(DocumentExport.Failed.class, () -> DocumentExport.export(
                tight, destination, producing(bytes(100, 21)), new AtomicBoolean(), ProjectArchive.Checkpoint.NONE));
        assertEquals(DocumentExport.Left.UNCHANGED, failure.left);
        assertTrue(String.valueOf(failure.getCause()), failure.getCause() instanceof ProjectArchive.InsufficientSpace);
        assertEquals(0, destination.writers);
        assertArrayEquals(previous, Files.readAllBytes(destination.file));
        assertEquals(List.of(), staged());
        FileDestination small = destination(bytes(5000, 22));
        DocumentExport.export(tight, small, producing(bytes(100, 23)), new AtomicBoolean(), ProjectArchive.Checkpoint.NONE);
        assertArrayEquals(bytes(100, 23), Files.readAllBytes(small.file));
    }
}
