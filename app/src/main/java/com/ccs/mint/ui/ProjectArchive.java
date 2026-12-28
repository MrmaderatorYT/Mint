package com.ccs.mint.ui;

import androidx.annotation.Nullable;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/** Portable project file, never native code. A backup holds only what Mint cannot
 * compute again; the file of a project in Documents/Mint ({@link #writeProject}) also
 * holds the saved analysis, which the engine checks before it uses it and drops when
 * another build of Mint made it. Import is staged, integrity checked, optionally
 * validated by the native engine, and published as a new project; an existing project
 * is never overwritten.
 *
 * <p>Interrupted transfers follow one policy (docs/production/state-transactions.md,
 * section 6): a restore stages under a hidden name that is never a project, writes a
 * journal and the project settings before it publishes, and leftovers of a dead
 * process are swept on the next listing or restore. A backup is staged privately,
 * copied into a destination confirmed empty, synced and read back; a destination that
 * was opened but not verified is removed when possible, and a restore refuses any
 * archive that does not end in its complete central directory, so a torn backup never
 * restores as valid. */
public final class ProjectArchive {
    static final long MAX_BINARY = 512L * 1024 * 1024;
    static final long MAX_PROGRAM = 16L * 1024 * 1024;
    static final long MAX_DEBUG = 128L * 1024 * 1024;
    /** AnalysisCache::kMaxFileBytes. A larger one is never written by the engine. */
    static final long MAX_ANALYSIS = 128L * 1024 * 1024;
    private static final int MAX_MANIFEST = 16384;
    /** Central directory plus end record for at most six short names is far below this. */
    private static final int MAX_TRAILER = 65536;
    private static final int END_RECORD = 22;
    static final String RESTORE_STAGING_PREFIX = ".import-project-";
    static final String RESTORE_JOURNAL_SUFFIX = ".target";
    private static final String LEGACY_RESTORE_STAGING = "import-project-[0-9]+";
    private static final String MANIFEST = "manifest.mint", SAVED_ANALYSIS = "analysis.mint";
    /** The derived state next to program.mint in the private directory of a project. */
    static final String ANALYSIS_FILE = "program.mint.analysis";
    static final String BACKUP_STAGING_PREFIX = "mint-project-";
    static final String BACKUP_STAGING_SUFFIX = ".mintproj";
    /** Staging paths owned by a transfer still running in this process. */
    private static final Set<Path> ACTIVE = new HashSet<>();

    /** Named boundaries of a backup or a restore. Product code passes {@link #NONE};
     * device fault tests end the process at one of them. */
    interface Checkpoint {
        Checkpoint NONE = (stage, detail) -> { };
        void reached(Stage stage, String detail) throws IOException;
    }

    enum Stage {
        /** One more member was appended to the private staged archive (detail: member). */
        STAGING_ENTRY,
        /** The staged archive is complete; the destination is still untouched. */
        STAGED,
        /** An export into a document that already held data copied that data
         * privately; the document is still untouched (detail: private copy). */
        PREVIOUS_KEPT,
        /** The destination was opened for writing; nothing written yet. A backup
         * destination was confirmed empty first. */
        DESTINATION_OPENED,
        /** Every byte was handed to the destination, synced where supported, and closed. */
        DESTINATION_CLOSED,
        /** The destination was read back and matches the staged archive byte for byte. */
        DESTINATION_VERIFIED,
        /** One more member was written and synced into the hidden restore stage (detail: member). */
        RESTORE_ENTRY,
        /** Integrity, end record and native validation passed; nothing is published. */
        RESTORE_VALIDATED,
        /** The journal and the project settings are durable; the directory is not published. */
        RESTORE_PREPARED,
        /** The project directory is published under its final name (detail: project id). */
        RESTORE_PUBLISHED
    }

    /** Settings that belong to a restored project but live outside its directory.
     * {@link #prepare} runs before the directory is published, so a published
     * project always has them; {@link #abandon} removes them for an id that was
     * never published, including one a dead process prepared. */
    interface Adoption {
        Adoption NONE = new Adoption() {
            @Override public void prepare(String projectId, Metadata metadata) { }
            @Override public void abandon(String projectId) { }
        };
        void prepare(String projectId, Metadata metadata) throws IOException;
        void abandon(String projectId);
    }

    /** A backup destination chosen by the user, normally a new document. */
    interface Destination {
        InputStream openRead() throws IOException;
        /** The returned stream's close must surface a failed sync or close of the destination. */
        OutputStream openWrite() throws IOException;
        /** Best-effort removal of a destination this backup wrote into; false when it stays. */
        boolean remove();
        /** Free bytes where the destination is stored, or -1 when that is unknown. */
        long available();
    }

    /** The destination was opened for writing and the transfer did not end verified. */
    static final class IncompleteDestination extends IOException {
        final boolean removed;

        IncompleteDestination(boolean removed, Throwable cause) {
            super((removed ? "Interrupted backup removed: " : "Interrupted backup could not be removed: ")
                    + (cause.getMessage() == null ? cause.toString() : cause.getMessage()), cause);
            this.removed = removed;
        }
    }

    /** Reading the destination back did not return exactly the staged archive. */
    static final class DestinationMismatch extends IOException {
        DestinationMismatch(long expected, long actual) {
            super("The destination holds " + actual + " of " + expected + " bytes or different content");
        }
    }

    /** The archive ends inside a member, lacks members, or lacks its complete end records. */
    static final class IncompleteArchive extends IOException {
        IncompleteArchive(String detail, Throwable cause) { super("Incomplete project archive: " + detail, cause); }
    }

    /** The manifest is not one that this version of Mint reads. */
    static final class UnsupportedVersion extends IOException {
        UnsupportedVersion() { super("Unsupported project archive version"); }
    }

    public static final class Metadata {
        public final String name;
        public final RawImportConfig raw;
        public final long selected, listing;
        public final int pane;
        public Metadata(String name, RawImportConfig raw, long selected, long listing, int pane) {
            if (name == null || name.indexOf('\0') >= 0 || name.getBytes(StandardCharsets.UTF_8).length > 4096 || pane < 0 || pane > 15)
                throw new IllegalArgumentException("Invalid project metadata");
            this.name = name; this.raw = raw; this.selected = selected; this.listing = listing; this.pane = pane;
        }

        Metadata named(String other) { return new Metadata(other, raw, selected, listing, pane); }
    }

    /** What a list of projects shows about a file, so that it need not be opened for it. */
    record Facts(String input, String format, String architecture, long saved) {
        static final Facts NONE = new Facts("", "", "", 0);

        Facts {
            if (input.indexOf('\0') >= 0 || input.getBytes(StandardCharsets.UTF_8).length > 4096 || saved < 0 ||
                    !format.matches(WORD) || !architecture.matches(WORD)) throw new IllegalArgumentException("Invalid project description");
        }

        private static final String WORD = "[A-Za-z0-9+._:-]{0,32}";

        Facts at(long time) { return new Facts(input, format, architecture, time); }

        /** The same facts with everything left out that a manifest cannot hold. */
        static Facts of(String input, String format, String architecture, long saved) {
            return new Facts(input == null || input.indexOf('\0') >= 0 || input.length() > 1024 ? "" : input,
                    format != null && format.matches(WORD) ? format : "",
                    architecture != null && architecture.matches(WORD) ? architecture : "", Math.max(0, saved));
        }
    }

    /** The first member of a project file: enough for a list, and nothing else was read or checked. */
    record Header(Metadata metadata, Facts facts, String binary, long binarySize, String edits, boolean analyzed) {
        /** The same program with the same work in it. */
        boolean isSameVersion(@Nullable Header other) { return other != null && binary.equals(other.binary) && edits.equals(other.edits); }
    }

    public static final class Restored {
        public final File binary;
        public final Metadata metadata;
        final Facts facts;
        private Restored(File binary, Metadata metadata, Facts facts) { this.binary = binary; this.metadata = metadata; this.facts = facts; }
    }

    public interface Validator { void validate(File directory, Metadata metadata) throws Exception; }

    interface DestinationReader { InputStream open() throws IOException; }
    interface DestinationWriter { OutputStream open() throws IOException; }

    static final class InsufficientSpace extends IOException {
        final long required;
        final long available;

        InsufficientSpace(long required, long available) {
            super("Not enough space for project backup");
            this.required = required;
            this.available = available;
        }
    }

    static final class DestinationNotEmpty extends IOException {
        DestinationNotEmpty() { super("Choose a new file for the project backup"); }
    }

    static void requireSpace(long required, long available) throws InsufficientSpace {
        if (available < required) throw new InsufficientSpace(required, available);
    }

    static long stagingSpaceRequired(File directory) throws IOException {
        long size = ownedFile(directory, "input.bin", MAX_BINARY).length()
                + ownedFile(directory, "program.mint", MAX_PROGRAM).length();
        Path bindingPath = directory.toPath().resolve("program.mint.debug");
        if (Files.exists(bindingPath, LinkOption.NOFOLLOW_LINKS)) {
            File metadata = ownedFile(directory, "program.mint.debug", 256);
            String[] binding = debugBinding(new String(Files.readAllBytes(metadata.toPath()), StandardCharsets.US_ASCII));
            size += metadata.length()
                    + ownedFile(directory, "program.mint.debug." + binding[1] + ".bin", MAX_DEBUG).length();
        }
        // Account for deflate expansion, the manifest and ZIP headers.
        return size + size / 100 + 65536;
    }

    /** The same for a file with the saved analysis. Compression makes it smaller, but nobody knows by how much. */
    static long savedSpaceRequired(File directory) throws IOException {
        return stagingSpaceRequired(directory) + new File(directory, ANALYSIS_FILE).length();
    }

    static void copyToNewDestination(File staged, DestinationReader reader, DestinationWriter writer)
            throws IOException {
        copyToNewDestination(staged, reader, writer, null);
    }

    private static void copyToNewDestination(File staged, DestinationReader reader, DestinationWriter writer,
                                             AtomicBoolean cancel) throws IOException {
        // A provider selected through CreateDocument should return an empty
        // document. Do not open a write stream unless that can be confirmed.
        try (InputStream existing = reader.open()) {
            if (existing == null) throw new IOException("Cannot check whether the backup destination is empty");
            if (existing.read() != -1) throw new DestinationNotEmpty();
        }
        try (InputStream input = new FileInputStream(staged); OutputStream output = writer.open()) {
            if (output == null) throw new IOException("Cannot open backup destination");
            byte[] buffer = new byte[65536];
            int count;
            while ((count = input.read(buffer)) != -1) {
                cancelled(cancel);
                if (count != 0) output.write(buffer, 0, count);
            }
        }
    }

    /** Stages the archive privately, then publishes it into an empty destination.
     * The project files are only read. Every failure before the destination is
     * opened for writing leaves it untouched; every later failure, including
     * cancellation, removes it when the destination allows that and is reported
     * as {@link IncompleteDestination}. */
    static void backup(File project, Metadata metadata, File staging, Destination destination,
                       AtomicBoolean cancel, Checkpoint checkpoint) throws IOException {
        sweepBackupStaging(staging);
        requireSpace(stagingSpaceRequired(project), staging.getUsableSpace());
        File temporary;
        synchronized (ProjectArchive.class) {
            temporary = File.createTempFile(BACKUP_STAGING_PREFIX, BACKUP_STAGING_SUFFIX, staging);
            ACTIVE.add(temporary.toPath());
        }
        try {
            try (FileOutputStream staged = new FileOutputStream(temporary)) {
                write(staged, project, metadata, cancel, checkpoint);
            }
            checkpoint.reached(Stage.STAGED, temporary.getName());
            long available = destination.available();
            if (available >= 0) requireSpace(temporary.length(), available);
            transfer(temporary, destination, cancel, checkpoint);
        } finally {
            try { Files.deleteIfExists(temporary.toPath()); }
            finally { release(temporary.toPath()); }
        }
    }

    static void transfer(File staged, Destination destination, AtomicBoolean cancel, Checkpoint checkpoint)
            throws IOException {
        final String expected = checksum(staged, cancel);
        final long length = staged.length();
        final boolean[] opened = {false};
        try {
            copyToNewDestination(staged, destination::openRead, () -> {
                OutputStream output = destination.openWrite();
                if (output == null) return null;
                opened[0] = true;
                try { checkpoint.reached(Stage.DESTINATION_OPENED, null); }
                catch (IOException | RuntimeException failure) { output.close(); throw failure; }
                return output;
            }, cancel);
            checkpoint.reached(Stage.DESTINATION_CLOSED, null);
            verifyDestination(destination, length, expected, cancel);
        } catch (IOException | RuntimeException failure) {
            // Nothing reached a destination that was never opened for writing;
            // it may even hold someone else's data, so it is never removed.
            if (!opened[0]) throw failure;
            throw new IncompleteDestination(destination.remove(), failure);
        }
        checkpoint.reached(Stage.DESTINATION_VERIFIED, null);
    }

    /** A provider can accept a write, fail its flush and still close cleanly. */
    static void verifyDestination(Destination destination, long length, String expected,
                                  AtomicBoolean cancel) throws IOException {
        MessageDigest hash = digest();
        long total = 0;
        try (InputStream input = destination.openRead()) {
            if (input == null) throw new IOException("Cannot read the destination back");
            byte[] buffer = new byte[65536];
            int count;
            while ((count = input.read(buffer)) != -1) {
                cancelled(cancel);
                total += count;
                if (total > length) break;
                hash.update(buffer, 0, count);
            }
        }
        if (total != length || !hex(hash.digest()).equals(expected)) throw new DestinationMismatch(length, total);
    }

    private static synchronized void release(Path path) { ACTIVE.remove(path); }

    static boolean isRestoreStaging(String name) {
        return name.startsWith(RESTORE_STAGING_PREFIX) || name.matches(LEGACY_RESTORE_STAGING);
    }

    /** Removes staged archives that a dead process left in {@code staging}. A staged
     * archive is a copy of authoritative files, never the only copy. */
    static synchronized int sweepBackupStaging(File staging) {
        int removed = 0;
        File[] children = staging.listFiles();
        if (children == null) return 0;
        for (File child : children) {
            String name = child.getName();
            Path path = child.toPath();
            if (!name.startsWith(BACKUP_STAGING_PREFIX) || !name.endsWith(BACKUP_STAGING_SUFFIX) ||
                    ACTIVE.contains(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) continue;
            try { if (Files.deleteIfExists(path)) removed++; }
            catch (IOException ignored) { /* Swept again next time. */ }
        }
        return removed;
    }

    /** Removes what an interrupted restore of a dead process left in project
     * storage: hidden stages (and the visible stage names older builds used),
     * then journals. A journal whose project was never published has its
     * prepared settings abandoned; a journal of a published project only goes. */
    static synchronized int sweepRestoreStaging(File projects, Adoption adoption) {
        File[] children = projects.listFiles();
        if (children == null) return 0;
        int removed = 0;
        for (File child : children) {
            Path path = child.toPath();
            if (isRestoreStaging(child.getName()) && !ACTIVE.contains(path) &&
                    Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) && removeStage(path)) removed++;
        }
        for (File child : children) {
            String name = child.getName();
            if (!name.startsWith(RESTORE_STAGING_PREFIX) || !name.endsWith(RESTORE_JOURNAL_SUFFIX)) continue;
            Path journal = child.toPath();
            Path stage = journal.resolveSibling(name.substring(0, name.length() - RESTORE_JOURNAL_SUFFIX.length()));
            if (ACTIVE.contains(stage) || Files.exists(stage, LinkOption.NOFOLLOW_LINKS) ||
                    !Files.isRegularFile(journal, LinkOption.NOFOLLOW_LINKS)) continue;
            String id = readJournal(journal);
            if (id != null && !Files.exists(projects.toPath().resolve(id), LinkOption.NOFOLLOW_LINKS))
                adoption.abandon(id);
            try { if (Files.deleteIfExists(journal)) removed++; }
            catch (IOException ignored) { /* Swept again next time. */ }
        }
        return removed;
    }

    /** A stage holds only files this class wrote. Anything else keeps the stage
     * (it stays hidden) rather than being traversed. */
    private static boolean removeStage(Path stage) {
        try {
            try (DirectoryStream<Path> files = Files.newDirectoryStream(stage)) {
                for (Path file : files) {
                    BasicFileAttributes attributes = Files.readAttributes(file, BasicFileAttributes.class,
                            LinkOption.NOFOLLOW_LINKS);
                    if (attributes.isDirectory()) return false;
                    Files.delete(file);
                }
            }
            Files.delete(stage);
            return true;
        } catch (IOException failure) {
            return false;
        }
    }

    private static String readJournal(Path journal) {
        try {
            if (Files.size(journal) > 512) return null;
            String id = new String(Files.readAllBytes(journal), StandardCharsets.US_ASCII);
            return id.matches("[a-z0-9:_-]{1,255}") && id.contains("-restored-") ? id : null;
        } catch (IOException unreadable) {
            return null;
        }
    }

    private static void writeJournal(Path journal, String id) throws IOException {
        try (FileOutputStream output = new FileOutputStream(journal.toFile())) {
            output.write(id.getBytes(StandardCharsets.US_ASCII));
            output.getFD().sync();
        }
    }

    /** Passes the archive through unchanged while counting it and keeping its last
     * bytes, so the end records can be checked after the members without a second
     * read of a stream that may come from a provider. */
    private static final class Tail extends FilterInputStream {
        private final byte[] ring = new byte[MAX_TRAILER + END_RECORD];
        private long total;

        Tail(InputStream source) { super(source); }

        @Override public int read() throws IOException {
            int value = in.read();
            if (value >= 0) keep(new byte[]{(byte) value}, 0, 1);
            return value;
        }

        @Override public int read(byte[] data, int offset, int length) throws IOException {
            int count = in.read(data, offset, length);
            if (count > 0) keep(data, offset, count);
            return count;
        }

        @Override public long skip(long count) throws IOException {
            byte[] scratch = new byte[8192];
            long skipped = 0;
            while (skipped < count) {
                int read = read(scratch, 0, (int) Math.min(scratch.length, count - skipped));
                if (read < 0) break;
                skipped += read;
            }
            return skipped;
        }

        @Override public boolean markSupported() { return false; }
        @Override public synchronized void mark(int limit) { }
        @Override public synchronized void reset() throws IOException { throw new IOException("mark not supported"); }

        private void keep(byte[] data, int offset, int count) {
            if (count > ring.length) {
                offset += count - ring.length;
                total += count - ring.length;
                count = ring.length;
            }
            while (count > 0) {
                int at = (int) (total % ring.length);
                int chunk = Math.min(count, ring.length - at);
                System.arraycopy(data, offset, ring, at, chunk);
                offset += chunk;
                count -= chunk;
                total += chunk;
            }
        }

        /** The last {@code count} bytes, oldest first; {@code count <= total}. */
        byte[] last(int count) {
            byte[] result = new byte[count];
            long start = total - count;
            for (int i = 0; i < count; i++) result[i] = ring[(int) ((start + i) % ring.length)];
            return result;
        }
    }

    private static long u32(byte[] data, int at) {
        return (data[at] & 255L) | ((data[at + 1] & 255L) << 8) | ((data[at + 2] & 255L) << 16) |
                ((data[at + 3] & 255L) << 24);
    }

    private static int u16(byte[] data, int at) { return (data[at] & 255) | ((data[at + 1] & 255) << 8); }

    /** The members alone can look complete: a sequential reader stops at the
     * first byte that is not a local header, so a copy torn anywhere after the
     * last member would restore. Mint writes a plain ZIP with no comment, so the
     * stream must end in exactly one end record that counts the members read,
     * points at a central directory naming each of them with the CRC and sizes
     * the reader verified, and is followed by nothing. */
    private static void requireEnd(Tail tail, List<ZipEntry> members) throws IOException {
        byte[] buffer = new byte[8192];
        long trailing = 0;
        int count;
        while ((count = tail.read(buffer, 0, buffer.length)) != -1) {
            trailing += count;
            if (trailing > MAX_TRAILER) throw new IOException("Unexpected data after the project archive");
        }
        long total = tail.total;
        if (total < END_RECORD) throw new IncompleteArchive("the end record is missing", null);
        byte[] end = tail.last(END_RECORD);
        if (u32(end, 0) != 0x06054b50L) throw new IncompleteArchive("the end record is missing", null);
        long size = u32(end, 12), offset = u32(end, 16);
        if (u16(end, 4) != 0 || u16(end, 6) != 0 || u16(end, 8) != members.size() ||
                u16(end, 10) != members.size() || u16(end, 20) != 0 || size > MAX_TRAILER ||
                offset + size + END_RECORD != total)
            throw new IncompleteArchive("the end record does not describe this archive", null);
        byte[] directory = Arrays.copyOf(tail.last((int) size + END_RECORD), (int) size);
        int at = 0;
        long previous = -1;
        for (ZipEntry member : members) {
            if (at + 46 > directory.length || u32(directory, at) != 0x02014b50L)
                throw new IncompleteArchive("the central directory is incomplete", null);
            int nameLength = u16(directory, at + 28);
            int next = at + 46 + nameLength + u16(directory, at + 30) + u16(directory, at + 32);
            if (next > directory.length) throw new IncompleteArchive("the central directory is incomplete", null);
            String name = new String(directory, at + 46, nameLength, StandardCharsets.UTF_8);
            long local = u32(directory, at + 42);
            if (!name.equals(member.getName()) || u32(directory, at + 16) != member.getCrc() ||
                    u32(directory, at + 20) != member.getCompressedSize() ||
                    u32(directory, at + 24) != member.getSize() ||
                    (previous < 0 ? local != 0 : local <= previous) || local >= offset)
                throw new IOException("The central directory does not match archive member " + member.getName());
            previous = local;
            at = next;
        }
        if (at != directory.length) throw new IOException("The central directory lists unexpected members");
    }

    static void cancelled(AtomicBoolean cancel) throws IOException {
        if (cancel != null && cancel.get()) throw new IOException("Project transfer cancelled");
    }

    static MessageDigest digest() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }

    static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder();
        for (byte value : bytes) text.append(String.format(java.util.Locale.ROOT, "%02x", value & 255));
        return text.toString();
    }

    private static File ownedFile(File directory, String name, long limit) throws IOException {
        File file = new File(directory, name);
        if (!Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS) || file.length() > limit ||
                !file.getCanonicalFile().getParentFile().equals(directory.getCanonicalFile()))
            throw new IOException("Missing, oversized or non-regular project file: " + name);
        return file;
    }

    static String checksum(File file, AtomicBoolean cancel) throws IOException {
        MessageDigest hash = digest();
        try (InputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[65536]; int count;
            while ((count = input.read(buffer)) != -1) { cancelled(cancel); if (count != 0) hash.update(buffer, 0, count); }
        }
        return hex(hash.digest());
    }

    private static void appendEntry(ZipOutputStream zip, String name, File file, long limit,
                                    String expectedHash, AtomicBoolean cancel) throws IOException {
        zip.putNextEntry(new ZipEntry(name));
        MessageDigest hash = digest(); long total = 0;
        try (InputStream input = new FileInputStream(file)) {
            byte[] buffer = new byte[65536]; int count;
            while ((count = input.read(buffer)) != -1) {
                cancelled(cancel); if (count == 0) continue;
                total += count; if (total > limit) throw new IOException("Project file grew beyond transfer limit");
                hash.update(buffer, 0, count); zip.write(buffer, 0, count);
            }
        }
        if (!hex(hash.digest()).equals(expectedHash)) throw new IOException("Project changed during backup; retry after edits finish");
        zip.closeEntry();
    }

    public static void write(OutputStream destination, File directory, Metadata metadata,
                             AtomicBoolean cancel) throws IOException {
        write(destination, directory, metadata, cancel, Checkpoint.NONE);
    }

    /** One file of a project, held open. The engine replaces its files by a rename, so an
     * edit during the write leaves this content as it was when the write began. */
    private static final class Member implements AutoCloseable {
        final String name, hash;
        final long size;
        private final FileInputStream content;

        Member(String name, File file, long limit, AtomicBoolean cancel) throws IOException {
            this.name = name;
            content = new FileInputStream(file);
            boolean read = false;
            try {
                final MessageDigest digest = digest();
                long total = 0;
                final byte[] buffer = new byte[65536];
                for (int count; (count = content.read(buffer)) != -1; ) {
                    cancelled(cancel);
                    if ((total += count) > limit) throw new IOException("Project file grew beyond transfer limit");
                    digest.update(buffer, 0, count);
                }
                size = total;
                hash = hex(digest.digest());
                read = true;
            } finally {
                if (!read) content.close();
            }
        }

        void append(ZipOutputStream zip, AtomicBoolean cancel) throws IOException {
            content.getChannel().position(0);
            zip.putNextEntry(new ZipEntry(name));
            final MessageDigest digest = digest();
            final byte[] buffer = new byte[65536];
            for (int count; (count = content.read(buffer)) != -1; ) {
                cancelled(cancel);
                digest.update(buffer, 0, count);
                zip.write(buffer, 0, count);
            }
            if (!hex(digest.digest()).equals(hash)) throw new IOException("Project changed while it was saved: " + name);
            zip.closeEntry();
        }

        byte[] bytes() throws IOException {
            content.getChannel().position(0);
            final ByteArrayOutputStream out = new ByteArrayOutputStream();
            final byte[] buffer = new byte[4096];
            for (int count; (count = content.read(buffer)) != -1; ) out.write(buffer, 0, count);
            return out.toByteArray();
        }

        @Override public void close() throws IOException { content.close(); }
    }

    /** Tells the versions of a project apart: the hash of the edits, and of the debug information that somebody loaded. */
    private static String edits(String program, @Nullable String debug) { return debug == null ? program : program + '+' + debug; }

    /** The same for the private directory of a project. */
    static String edits(File directory) throws IOException {
        final String program = checksum(ownedFile(directory, "program.mint", MAX_PROGRAM), null);
        if (!Files.exists(new File(directory, "program.mint.debug").toPath(), LinkOption.NOFOLLOW_LINKS)) return program;
        final File binding = ownedFile(directory, "program.mint.debug", 256);
        return edits(program, debugBinding(new String(Files.readAllBytes(binding.toPath()), StandardCharsets.US_ASCII))[1]);
    }

    /** Writes the file of a project with its saved analysis, when it has one, and returns the
     * hash of the binary and what the version is known by. Edits that arrive meanwhile are not in the file. */
    static String[] writeProject(OutputStream destination, File directory, Metadata metadata, Facts facts,
                                 AtomicBoolean cancel) throws IOException {
        final List<Member> members = new ArrayList<>();
        try {
            final Member program = member(members, "program.mint", ownedFile(directory, "program.mint", MAX_PROGRAM), MAX_PROGRAM, cancel);
            Member analysis = null, binding = null, debug = null;
            if (Files.exists(new File(directory, ANALYSIS_FILE).toPath(), LinkOption.NOFOLLOW_LINKS))
                analysis = member(members, SAVED_ANALYSIS, ownedFile(directory, ANALYSIS_FILE, MAX_ANALYSIS), MAX_ANALYSIS, cancel);
            final Member binary = member(members, "input.bin", ownedFile(directory, "input.bin", MAX_BINARY), MAX_BINARY, cancel);
            if (Files.exists(new File(directory, "program.mint.debug").toPath(), LinkOption.NOFOLLOW_LINKS)) {
                binding = member(members, "debug.metadata", ownedFile(directory, "program.mint.debug", 256), 256, cancel);
                final String[] identity = debugBinding(new String(binding.bytes(), StandardCharsets.US_ASCII));
                if (!identity[0].equals(binary.hash)) throw new IOException("External debug source binding mismatch");
                debug = member(members, "external-debug.bin", ownedFile(directory, "program.mint.debug." + identity[1] + ".bin", MAX_DEBUG), MAX_DEBUG, cancel);
                if (!debug.hash.equals(identity[1])) throw new IOException("External debug checksum mismatch");
            }
            final StringBuilder manifest = new StringBuilder("MINT_PROJECT 2\n").append(manifest(metadata, binary.hash, binary.size, program.hash, program.size));
            if (binding != null) manifest.append("debug-metadata-sha256=").append(binding.hash).append("\ndebug-metadata-size=").append(binding.size)
                    .append("\ndebug-sha256=").append(debug.hash).append("\ndebug-size=").append(debug.size).append('\n');
            manifest.append("input=").append(Base64.getEncoder().encodeToString(facts.input.getBytes(StandardCharsets.UTF_8)))
                    .append("\nformat=").append(facts.format).append("\narch=").append(facts.architecture).append("\nsaved=").append(facts.saved).append('\n');
            if (analysis != null) manifest.append("analysis-sha256=").append(analysis.hash).append("\nanalysis-size=").append(analysis.size).append('\n');
            try (ZipOutputStream zip = new ZipOutputStream(destination)) {
                // This runs again after every session with changes, so speed matters more than the last percent of size.
                zip.setLevel(java.util.zip.Deflater.BEST_SPEED);
                zip.putNextEntry(new ZipEntry(MANIFEST));
                zip.write(manifest.toString().getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
                for (Member member : new Member[]{binary, program, analysis, binding, debug}) if (member != null) member.append(zip, cancel);
                cancelled(cancel);
                zip.finish();
            }
            return new String[]{binary.hash, edits(program.hash, debug == null ? null : debug.hash)};
        } finally {
            for (Member member : members) member.close();
        }
    }

    private static Member member(List<Member> members, String name, File file, long limit, AtomicBoolean cancel) throws IOException {
        final Member member = new Member(name, file, limit, cancel);
        members.add(member);
        return member;
    }

    /** The lines that every version has. */
    private static String manifest(Metadata metadata, String binaryHash, long binarySize, String programHash, long programSize) {
        return "binary-sha256=" + binaryHash + "\nbinary-size=" + binarySize +
                "\nprogram-sha256=" + programHash + "\nprogram-size=" + programSize +
                "\nname=" + Base64.getEncoder().encodeToString(metadata.name.getBytes(StandardCharsets.UTF_8)) +
                "\nraw=" + (metadata.raw == null ? "" : metadata.raw.architecture) +
                "\nbase=" + Long.toUnsignedString(metadata.raw == null ? 0 : metadata.raw.baseAddress, 16) +
                "\nentry=" + Long.toUnsignedString(metadata.raw == null ? 0 : metadata.raw.entryAddress, 16) +
                "\nselected=" + Long.toUnsignedString(metadata.selected, 16) +
                "\nlisting=" + Long.toUnsignedString(metadata.listing, 16) + "\npane=" + metadata.pane + "\n";
    }

    /** Reads what a list needs from the front of a project file, or returns null when the
     * content is something else, for example an APK, which is a ZIP too. */
    static Header peek(InputStream source) throws IOException {
        final ZipInputStream zip = new ZipInputStream(new BufferedInputStream(source, 8192));
        final ByteArrayOutputStream text = new ByteArrayOutputStream();
        try {
            final ZipEntry first = zip.getNextEntry();
            if (first == null || !first.getName().equals(MANIFEST)) return null;
            final byte[] buffer = new byte[4096];
            for (int count; (count = zip.read(buffer)) != -1; ) {
                text.write(buffer, 0, count);
                if (text.size() > MAX_MANIFEST) throw new IOException("Archive entry exceeds decompressed limit: " + MANIFEST);
            }
        } catch (EOFException torn) {
            throw new IncompleteArchive("it ends inside " + MANIFEST, torn);
        } catch (java.util.zip.ZipException | IllegalArgumentException other) {
            return null; // Not a ZIP, or one with names that Mint never writes.
        }
        final String[] values = parse(text.toString(StandardCharsets.UTF_8.name()));
        try {
            return new Header(metadata(values), facts(values), values[0], Long.parseLong(values[1]), edits(values[2], values[13]), values[ANALYSIS] != null);
        } catch (NumberFormatException invalid) {
            throw new IOException("Invalid project size", invalid);
        }
    }

    private static Facts facts(String[] values) throws IOException {
        if (values[INPUT] == null) return Facts.NONE;
        try {
            return new Facts(new String(Base64.getDecoder().decode(values[INPUT]), StandardCharsets.UTF_8), values[INPUT + 1], values[INPUT + 2], Long.parseLong(values[INPUT + 3]));
        } catch (IllegalArgumentException invalid) {
            throw new IOException("Invalid project description", invalid);
        }
    }

    static void write(OutputStream destination, File directory, Metadata metadata,
                      AtomicBoolean cancel, Checkpoint checkpoint) throws IOException {
        File binary = ownedFile(directory, "input.bin", MAX_BINARY);
        File program = ownedFile(directory, "program.mint", MAX_PROGRAM);
        String binaryHash = checksum(binary, cancel), programHash = checksum(program, cancel);
        File debugMetadata=null,debugBinary=null;String metadataHash="",debugHash="";
        if(Files.exists(new File(directory,"program.mint.debug").toPath(),LinkOption.NOFOLLOW_LINKS)) {
            debugMetadata=ownedFile(directory,"program.mint.debug",256);
            String[] binding=debugBinding(new String(Files.readAllBytes(debugMetadata.toPath()),StandardCharsets.US_ASCII));
            if(!binding[0].equals(binaryHash))throw new IOException("External debug source binding mismatch");
            debugBinary=ownedFile(directory,"program.mint.debug."+binding[1]+".bin",MAX_DEBUG);
            debugHash=checksum(debugBinary,cancel);if(!debugHash.equals(binding[1]))throw new IOException("External debug checksum mismatch");
            metadataHash=checksum(debugMetadata,cancel);
        }
        String manifest = "MINT_PROJECT 1\n" + manifest(metadata, binaryHash, binary.length(), programHash, program.length());
        if(debugMetadata!=null)manifest+="debug-metadata-sha256="+metadataHash+"\ndebug-metadata-size="+debugMetadata.length()+"\ndebug-sha256="+debugHash+"\ndebug-size="+debugBinary.length()+"\n";
        try (ZipOutputStream zip = new ZipOutputStream(destination)) {
            zip.putNextEntry(new ZipEntry(MANIFEST));
            zip.write(manifest.getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
            checkpoint.reached(Stage.STAGING_ENTRY, MANIFEST);
            appendEntry(zip, "input.bin", binary, MAX_BINARY, binaryHash, cancel);
            checkpoint.reached(Stage.STAGING_ENTRY, "input.bin");
            appendEntry(zip, "program.mint", program, MAX_PROGRAM, programHash, cancel);
            checkpoint.reached(Stage.STAGING_ENTRY, "program.mint");
            if(debugMetadata!=null){appendEntry(zip,"debug.metadata",debugMetadata,256,metadataHash,cancel);appendEntry(zip,"external-debug.bin",debugBinary,MAX_DEBUG,debugHash,cancel);checkpoint.reached(Stage.STAGING_ENTRY,"external-debug.bin");}
            cancelled(cancel); zip.finish();
        }
    }

    /** The place of the first description and of the hash of the analysis among the values of {@link #parse}. */
    private static final int INPUT = 15, ANALYSIS = 19;

    /** Version 2 adds a description for lists and, when there is one, the saved analysis. */
    private static String[] parse(String manifest) throws IOException {
        final boolean described = manifest.startsWith("MINT_PROJECT 2\n");
        if (manifest.indexOf('\0') >= 0 || !described && !manifest.startsWith("MINT_PROJECT 1\n")) throw new UnsupportedVersion();
        String[] keys = {"binary-sha256", "binary-size", "program-sha256", "program-size", "name", "raw", "base", "entry", "selected", "listing", "pane","debug-metadata-sha256","debug-metadata-size","debug-sha256","debug-size",
                "input", "format", "arch", "saved", "analysis-sha256", "analysis-size"};
        String[] values = new String[keys.length]; Set<String> seen = new HashSet<>();
        String[] lines = manifest.split("\n", -1);
        for (int line = 1; line < lines.length; line++) {
            if (line == lines.length - 1 && lines[line].isEmpty()) continue;
            int separator = lines[line].indexOf('=');
            if (separator < 0) throw new IOException("Malformed project manifest");
            String key = lines[line].substring(0, separator); int index = -1;
            for (int i = 0; i < (described ? keys.length : INPUT); i++) if (keys[i].equals(key)) index = i;
            if (index < 0 || !seen.add(key)) throw new IOException("Unknown or duplicate project metadata");
            values[index] = lines[line].substring(separator + 1);
        }
        for(int i=0;i<11;i++)if(values[i]==null)throw new IOException("Missing project metadata");
        boolean debug = values[11] != null || values[12] != null || values[13] != null || values[14] != null;
        if (!values[0].matches("[0-9a-f]{64}") || !values[2].matches("[0-9a-f]{64}") ||
                (debug && (values[11]==null || values[12]==null || values[13]==null || values[14]==null || !values[11].matches("[0-9a-f]{64}") || !values[13].matches("[0-9a-f]{64}"))))
            throw new IOException("Missing project metadata/checksums");
        if (described) {
            for (int i = INPUT; i < ANALYSIS; i++) if (values[i] == null) throw new IOException("Missing project metadata");
            if ((values[ANALYSIS] == null) != (values[ANALYSIS + 1] == null) || values[ANALYSIS] != null && !values[ANALYSIS].matches("[0-9a-f]{64}"))
                throw new IOException("Missing project metadata/checksums");
        }
        return values;
    }
    private static String[] debugBinding(String metadata) throws IOException {
        String[] lines=metadata.split("\n",-1);
        if(lines.length!=5 || !lines[0].equals("MINT_DEBUG 1") || !lines[1].matches("[0-9a-f]{64}") || !lines[2].matches("[0-9a-f]{64}") ||
                (!lines[3].equals("0") && !lines[3].equals("1")) || !lines[4].isEmpty())throw new IOException("Malformed external debug binding");
        return new String[]{lines[1],lines[2]};
    }

    /** The only names an archive may carry, and the limit each one is held to.
     * An entry name is accepted verbatim, never normalised: a backup Mint wrote
     * holds exactly these strings, so anything else — `../x`, an absolute path,
     * `sub/x`, `./x`, a backslash form or a directory record — is refused
     * instead of being resolved and guessed at. */
    private static long entryLimit(String name) throws IOException {
        if (name.isEmpty() || name.indexOf('/') >= 0 || name.indexOf('\\') >= 0 ||
                name.equals(".") || name.equals(".."))
            throw new IOException("Archive entry is not a plain file name: " + name);
        if (name.equals(MANIFEST)) return MAX_MANIFEST;
        if (name.equals("input.bin")) return MAX_BINARY;
        if (name.equals("program.mint")) return MAX_PROGRAM;
        if (name.equals("debug.metadata")) return 256;
        if (name.equals("external-debug.bin")) return MAX_DEBUG;
        if (name.equals(SAVED_ANALYSIS)) return MAX_ANALYSIS;
        throw new IOException("Unexpected project archive entry: " + name);
    }

    /** Belt and braces over the exact-name rule above: whatever a future name
     * policy allows, the resolved file must still be a direct child of the
     * owned staging directory, never a descendant and never a parent. */
    private static Path stagedPath(Path stage, String name) throws IOException {
        Path target = stage.resolve(name).normalize();
        if (!stage.equals(target.getParent()))
            throw new IOException("Archive entry escapes the staging directory: " + name);
        return target;
    }

    private static long address(String value) {
        if (!value.matches("[0-9a-f]{1,16}")) throw new IllegalArgumentException("Invalid project address");
        return Long.parseUnsignedLong(value, 16);
    }

    private static Metadata metadata(String[] values) throws IOException {
        try {
            long base = address(values[6]), entry = address(values[7]);
            if (values[5].isEmpty() && (base != 0 || entry != 0)) throw new IllegalArgumentException("Non-raw project contains raw addresses");
            RawImportConfig raw = values[5].isEmpty() ? null : new RawImportConfig(values[5], base, entry);
            byte[] name = Base64.getDecoder().decode(values[4]);
            String decoded = new String(name, StandardCharsets.UTF_8);
            if (!java.util.Arrays.equals(name, decoded.getBytes(StandardCharsets.UTF_8))) throw new IllegalArgumentException("Invalid UTF-8 name");
            return new Metadata(decoded, raw, address(values[8]), address(values[9]), Integer.parseInt(values[10]));
        } catch (IllegalArgumentException error) { throw new IOException("Invalid project configuration: " + error.getMessage(), error); }
    }

    public static Restored restore(InputStream source, File projects, AtomicBoolean cancel,
                                    Validator validator) throws Exception {
        return restore(source, projects, cancel, validator, Adoption.NONE, Checkpoint.NONE);
    }

    static Restored restore(InputStream source, File projects, AtomicBoolean cancel, Validator validator,
                            Adoption adoption, Checkpoint checkpoint) throws Exception {
        cancelled(cancel);
        if (!projects.isDirectory() && !projects.mkdirs()) throw new IOException("Cannot create project storage");
        if (Files.isSymbolicLink(projects.toPath())) throw new IOException("Project storage must not be a symbolic link");
        sweepRestoreStaging(projects, adoption);
        // The hidden name can never be a project identifier, so a stage a dead
        // process leaves behind is never listed or opened as a project.
        Path stage;
        synchronized (ProjectArchive.class) {
            stage = Files.createTempDirectory(projects.toPath(), RESTORE_STAGING_PREFIX);
            ACTIVE.add(stage);
        }
        Path journal = stage.resolveSibling(stage.getFileName() + RESTORE_JOURNAL_SUFFIX);
        boolean published = false;String restoredDebugName=null;String prepared=null;
        try {
            byte[] manifest = null; Set<String> entries = new HashSet<>(); List<ZipEntry> members = new ArrayList<>();
            Tail tail = new Tail(new BufferedInputStream(source, 65536));
            try (ZipInputStream zip = new ZipInputStream(tail)) {
                ZipEntry entry;
                while ((entry = nextEntry(zip)) != null) {
                    cancelled(cancel); String name = entry.getName();
                    if (entry.isDirectory()) throw new IOException("Archive directory entries are not supported: " + name);
                    // A second copy of the same name would silently win over the
                    // first, because both are written to one staging file. The
                    // count checks below cannot see it, so duplicates are their
                    // own refusal rather than a last-one-wins policy.
                    if (!entries.add(name)) throw new IOException("Duplicate archive entry: " + name);
                    long limit = entryLimit(name);
                    File target = name.equals(MANIFEST) ? null : stagedPath(stage, name).toFile();
                    // The declared size bounds the read only in the direction it
                    // is trustworthy: it can refuse a decompression bomb before
                    // the first byte, and it is cross-checked against what was
                    // actually inflated below.
                    long declared = entry.getSize();
                    if (declared > limit) throw new IOException("Archive entry declares more than its limit: " + name);
                    ByteArrayOutputStream text = target == null ? new ByteArrayOutputStream() : null;
                    try (OutputStream output = text != null ? text : new FileOutputStream(target)) {
                        byte[] buffer = new byte[65536]; long total = 0; int count;
                        while ((count = zip.read(buffer)) != -1) {
                            cancelled(cancel); if (count == 0) continue;
                            total += count; if (total > limit) throw new IOException("Archive entry exceeds decompressed limit: " + name);
                            output.write(buffer, 0, count);
                        }
                        if (declared >= 0 && total != declared)
                            throw new IOException("Archive entry is shorter than its declared size: " + name);
                        if (output instanceof FileOutputStream) ((FileOutputStream) output).getFD().sync();
                        zip.closeEntry();
                    } catch (EOFException torn) {
                        throw new IncompleteArchive("it ends inside " + name, torn);
                    }
                    if (text != null) manifest = text.toByteArray();
                    members.add(entry);
                    checkpoint.reached(Stage.RESTORE_ENTRY, name);
                    cancelled(cancel);
                }
                final int expected = 3 + (entries.contains("debug.metadata") || entries.contains("external-debug.bin") ? 2 : 0)
                        + (entries.contains(SAVED_ANALYSIS) ? 1 : 0);
                if (manifest == null || entries.size() != expected) throw new IncompleteArchive("members are missing", null);
                requireEnd(tail, members);
            }
            String[] values = parse(new String(manifest, StandardCharsets.UTF_8));
            Metadata metadata = metadata(values); Facts facts = facts(values);
            File binary = ownedFile(stage.toFile(), "input.bin", MAX_BINARY), program = ownedFile(stage.toFile(), "program.mint", MAX_PROGRAM);
            try {
                if (Long.parseLong(values[1]) != binary.length() || Long.parseLong(values[3]) != program.length())
                    throw new IOException("Project size mismatch");
            } catch (NumberFormatException invalid) { throw new IOException("Invalid project size", invalid); }
            if (!values[0].equals(checksum(binary, cancel)) || !values[2].equals(checksum(program, cancel)))
                throw new IOException("Project checksum mismatch");
            if((values[11]!=null)!=entries.contains("external-debug.bin"))throw new IOException("External debug archive metadata mismatch");
            if ((values[ANALYSIS] != null) != entries.contains(SAVED_ANALYSIS)) throw new IOException("Saved analysis does not match the project metadata");
            if (values[ANALYSIS] != null) {
                File analysis = ownedFile(stage.toFile(), SAVED_ANALYSIS, MAX_ANALYSIS);
                try { if (Long.parseLong(values[ANALYSIS + 1]) != analysis.length()) throw new IOException("Saved analysis size mismatch"); }
                catch (NumberFormatException invalid) { throw new IOException("Invalid saved analysis size", invalid); }
                if (!values[ANALYSIS].equals(checksum(analysis, cancel))) throw new IOException("Saved analysis checksum mismatch");
                // Only a place in the project: the engine decides on opening whether it fits the binary, the edits and itself.
                Files.move(analysis.toPath(), stage.resolve(ANALYSIS_FILE));
            }
            if(values[11]!=null) {
                File binding=ownedFile(stage.toFile(),"debug.metadata",256),debug=ownedFile(stage.toFile(),"external-debug.bin",MAX_DEBUG);
                try{if(Long.parseLong(values[12])!=binding.length() || Long.parseLong(values[14])!=debug.length())throw new IOException("External debug size mismatch");}
                catch(NumberFormatException invalid){throw new IOException("Invalid external debug size",invalid);}
                if(!values[11].equals(checksum(binding,cancel)) || !values[13].equals(checksum(debug,cancel)))throw new IOException("External debug archive checksum mismatch");
                String[] identity=debugBinding(new String(Files.readAllBytes(binding.toPath()),StandardCharsets.US_ASCII));
                if(!identity[0].equals(values[0]) || !identity[1].equals(values[13]))throw new IOException("External debug identity mismatch");
                restoredDebugName="program.mint.debug."+identity[1]+".bin";
                Files.move(debug.toPath(),stage.resolve(restoredDebugName));Files.move(binding.toPath(),stage.resolve("program.mint.debug"));
            }
            cancelled(cancel);
            if (validator != null) validator.validate(stage.toFile(), metadata);
            cancelled(cancel);
            checkpoint.reached(Stage.RESTORE_VALIDATED, null);
            cancelled(cancel);
            String id = values[0] + "-restored-" + UUID.randomUUID() +
                    (metadata.raw == null ? "" : metadata.raw.projectSuffix());
            Path destination = projects.toPath().resolve(id);
            // Journal first, then the settings: a death before the move leaves a
            // journal the next sweep uses to abandon settings of an id that was
            // never published; after the move the project has them already.
            writeJournal(journal, id);
            prepared = id;
            adoption.prepare(id, metadata);
            checkpoint.reached(Stage.RESTORE_PREPARED, id);
            cancelled(cancel);
            // No REPLACE_EXISTING: importing a backup must never destroy live edits.
            Files.move(stage, destination, StandardCopyOption.ATOMIC_MOVE);
            published = true;
            checkpoint.reached(Stage.RESTORE_PUBLISHED, id);
            try { Files.deleteIfExists(journal); }
            catch (IOException ignored) { /* The next sweep removes a journal of a published project. */ }
            return new Restored(destination.resolve("input.bin").toFile(), metadata, facts);
        } finally {
            try {
                if (!published) {
                    // These are the only files we create in the exact owned staging directory.
                    for (String name : new String[]{"input.bin", "program.mint","debug.metadata","external-debug.bin","program.mint.debug",SAVED_ANALYSIS,ANALYSIS_FILE,ProjectFiles.LINK,ProjectFiles.NEXT_LINK}) Files.deleteIfExists(stage.resolve(name));
                    if(restoredDebugName!=null)Files.deleteIfExists(stage.resolve(restoredDebugName));
                    Files.deleteIfExists(stage);
                    if (prepared != null) adoption.abandon(prepared);
                    Files.deleteIfExists(journal);
                }
            } finally {
                release(stage);
            }
        }
    }

    /** A header cut inside its name or extra field is an incomplete archive too. */
    private static ZipEntry nextEntry(ZipInputStream zip) throws IOException {
        try { return zip.getNextEntry(); }
        catch (EOFException torn) { throw new IncompleteArchive("it ends inside a member header", torn); }
    }

    private ProjectArchive() {}
}
