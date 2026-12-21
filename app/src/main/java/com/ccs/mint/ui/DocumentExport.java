package com.ccs.mint.ui;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/** Publishes a file Mint produced into a document the user picked: the patched
 * binary, a pseudo-C report, confirmed version-tracking pairs. The policy is
 * docs/production/state-transactions.md, section 6, "Document exports".
 *
 * <p>The content is complete in private storage before the document is opened
 * for writing. After writing, the document is synced, read back and compared.
 * A failure after the document was opened is never reported as success:
 * <ul>
 * <li>a new (empty) document is removed when the provider allows it;</li>
 * <li>a document that already held data is never removed. Its content was
 * copied privately before the overwrite and is written back and verified.</li>
 * </ul>
 * Only Mint's own death in the middle of writing leaves a torn document; it
 * cannot be removed or put back without the grant that died with the process. */
final class DocumentExport {
    static final String PREFIX = "mint-export-";
    static final String STAGED = ".staged";
    static final String PREVIOUS = ".previous";
    /** Free space left on Mint's own storage while it keeps a previous copy. */
    static final long RESERVE = 32L * 1024 * 1024;
    /** Staged paths owned by an export still running in this process. */
    private static final Set<Path> ACTIVE = new HashSet<>();

    /** Writes the complete content to {@code staged}, a path that does not exist yet. */
    interface Producer { void write(File staged) throws Exception; }

    /** What a failed export left in the selected document. */
    enum Left {
        /** Nothing was written: the document is exactly as it was. */
        UNCHANGED,
        /** A new document was partly written and is gone. */
        REMOVED,
        /** A new document was partly written and could not be removed. */
        INCOMPLETE,
        /** A document that held data was overwritten; its previous content is back and verified. */
        RESTORED,
        /** A document that held data was overwritten and its previous content could not be put back. */
        OVERWRITTEN
    }

    static final class Failed extends IOException {
        final Left left;

        Failed(Left left, Throwable cause) {
            super("Export failed, destination " + left + ": "
                    + (cause.getMessage() == null ? cause.toString() : cause.getMessage()), cause);
            this.left = left;
        }
    }

    /** Every product failure is a {@link Failed} saying what the document holds. */
    static void export(File staging, ProjectArchive.Destination destination, Producer producer,
                       AtomicBoolean cancel, ProjectArchive.Checkpoint checkpoint) throws IOException {
        sweep(staging);
        String token = PREFIX + UUID.randomUUID();
        File staged = new File(staging, token + STAGED);
        File previous = new File(staging, token + PREVIOUS);
        reserve(staged.toPath());
        try {
            try {
                producer.write(staged);
                if (!Files.isRegularFile(staged.toPath(), LinkOption.NOFOLLOW_LINKS))
                    throw new IOException("The export produced no file");
                checkpoint.reached(ProjectArchive.Stage.STAGED, staged.getName());
            } catch (Exception failure) {
                throw new Failed(Left.UNCHANGED, failure);
            }
            publish(staged, previous, staging, destination, cancel, checkpoint);
        } finally {
            try { Files.deleteIfExists(staged.toPath()); } catch (IOException ignored) { /* Swept next time. */ }
            try { Files.deleteIfExists(previous.toPath()); } catch (IOException ignored) { /* Swept next time. */ }
            release(staged.toPath());
        }
    }

    private static void publish(File staged, File previous, File staging, ProjectArchive.Destination destination,
                                AtomicBoolean cancel, ProjectArchive.Checkpoint checkpoint) throws IOException {
        final long length = staged.length();
        final String expected, kept;
        try {
            expected = ProjectArchive.checksum(staged, cancel);
            kept = keepPrevious(destination, previous, staging, cancel);
            if (kept != null) checkpoint.reached(ProjectArchive.Stage.PREVIOUS_KEPT, previous.getName());
            long available = destination.available();
            if (available >= 0) ProjectArchive.requireSpace(length - (kept == null ? 0 : previous.length()), available);
        } catch (IOException | RuntimeException failure) {
            throw new Failed(Left.UNCHANGED, failure);
        }
        boolean opened = false;
        try {
            try (OutputStream output = destination.openWrite()) {
                if (output == null) throw new IOException("Cannot open the export destination");
                opened = true;
                checkpoint.reached(ProjectArchive.Stage.DESTINATION_OPENED, null);
                copy(staged, output, cancel);
            }
            checkpoint.reached(ProjectArchive.Stage.DESTINATION_CLOSED, null);
            ProjectArchive.verifyDestination(destination, length, expected, cancel);
        } catch (IOException | RuntimeException failure) {
            if (!opened) throw new Failed(Left.UNCHANGED, failure);
            if (kept == null) throw new Failed(destination.remove() ? Left.REMOVED : Left.INCOMPLETE, failure);
            throw new Failed(putBack(previous, kept, destination, failure) ? Left.RESTORED : Left.OVERWRITTEN, failure);
        }
        checkpoint.reached(ProjectArchive.Stage.DESTINATION_VERIFIED, null);
    }

    /** Null for an empty document. Otherwise copies its content into
     * {@code previous} and returns its SHA-256; the document is only read. */
    private static String keepPrevious(ProjectArchive.Destination destination, File previous, File staging,
                                       AtomicBoolean cancel) throws IOException {
        try (InputStream input = destination.openRead()) {
            if (input == null) throw new IOException("Cannot read the selected file");
            byte[] buffer = new byte[65536];
            int count = input.read(buffer);
            while (count == 0) count = input.read(buffer);
            if (count == -1) return null;
            long usable = staging.getUsableSpace();
            MessageDigest hash = ProjectArchive.digest();
            long total = 0;
            try (FileOutputStream output = new FileOutputStream(previous)) {
                do {
                    ProjectArchive.cancelled(cancel);
                    total += count;
                    if (total > usable - RESERVE) throw new ProjectArchive.InsufficientSpace(total + RESERVE, usable);
                    output.write(buffer, 0, count);
                    hash.update(buffer, 0, count);
                } while ((count = input.read(buffer)) != -1);
                output.getFD().sync();
            }
            return ProjectArchive.hex(hash.digest());
        }
    }

    /** Writes the previous content back and reads it back; false when the document may be torn. */
    private static boolean putBack(File previous, String kept, ProjectArchive.Destination destination,
                                   Throwable failure) {
        try {
            try (OutputStream output = destination.openWrite()) {
                if (output == null) throw new IOException("Cannot reopen the selected file");
                copy(previous, output, null);
            }
            ProjectArchive.verifyDestination(destination, previous.length(), kept, null);
            return true;
        } catch (IOException | RuntimeException again) {
            failure.addSuppressed(again);
            return false;
        }
    }

    private static void copy(File source, OutputStream output, AtomicBoolean cancel) throws IOException {
        try (InputStream input = new FileInputStream(source)) {
            byte[] buffer = new byte[65536];
            int count;
            while ((count = input.read(buffer)) != -1) {
                ProjectArchive.cancelled(cancel);
                if (count != 0) output.write(buffer, 0, count);
            }
        }
    }

    private static synchronized void reserve(Path staged) { ACTIVE.add(staged); }
    private static synchronized void release(Path staged) { ACTIVE.remove(staged); }

    /** Removes what a dead export left in {@code staging}: staged content, the
     * native exporter's temporary beside it, and the private copy of an
     * overwritten document, which cannot be written back without the user's
     * grant. Files of exports still running in this process stay. */
    static synchronized int sweep(File staging) {
        File[] children = staging.listFiles();
        if (children == null) return 0;
        int removed = 0;
        for (File child : children) {
            String name = child.getName();
            if (!name.startsWith(PREFIX)) continue;
            String owner;
            int temporary = name.indexOf(STAGED + ".tmp.");
            if (name.endsWith(STAGED)) owner = name;
            else if (name.endsWith(PREVIOUS)) owner = name.substring(0, name.length() - PREVIOUS.length()) + STAGED;
            else if (temporary > 0) owner = name.substring(0, temporary) + STAGED;
            else continue;
            Path path = child.toPath();
            if (ACTIVE.contains(path.resolveSibling(owner)) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
                continue;
            try { if (Files.deleteIfExists(path)) removed++; }
            catch (IOException ignored) { /* Swept again next time. */ }
        }
        return removed;
    }

    private DocumentExport() {}
}
