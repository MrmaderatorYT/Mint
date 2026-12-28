package com.ccs.mint.ui;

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

/** Portable authoritative project backup, never native code or an analysis cache.
 * Import is staged, integrity checked, optionally validated by the native engine,
 * and published as a new project; an existing project is never overwritten.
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
    private static final int MAX_MANIFEST = 16384;
    /** Central directory plus end record for at most five short names is far below this. */
    private static final int MAX_TRAILER = 65536;
    private static final int END_RECORD = 22;
    static final String RESTORE_STAGING_PREFIX = ".import-project-";
    static final String RESTORE_JOURNAL_SUFFIX = ".target";
    private static final String LEGACY_RESTORE_STAGING = "import-project-[0-9]+";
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
    }

    public static final class Restored {
        public final File binary;
        public final Metadata metadata;
        private Restored(File binary, Metadata metadata) { this.binary = binary; this.metadata = metadata; }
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
        String manifest = "MINT_PROJECT 1\n" +
                "binary-sha256=" + binaryHash + "\nbinary-size=" + binary.length() +
                "\nprogram-sha256=" + programHash + "\nprogram-size=" + program.length() +
                "\nname=" + Base64.getEncoder().encodeToString(metadata.name.getBytes(StandardCharsets.UTF_8)) +
                "\nraw=" + (metadata.raw == null ? "" : metadata.raw.architecture) +
                "\nbase=" + Long.toUnsignedString(metadata.raw == null ? 0 : metadata.raw.baseAddress, 16) +
                "\nentry=" + Long.toUnsignedString(metadata.raw == null ? 0 : metadata.raw.entryAddress, 16) +
                "\nselected=" + Long.toUnsignedString(metadata.selected, 16) +
                "\nlisting=" + Long.toUnsignedString(metadata.listing, 16) + "\npane=" + metadata.pane + "\n";
        if(debugMetadata!=null)manifest+="debug-metadata-sha256="+metadataHash+"\ndebug-metadata-size="+debugMetadata.length()+"\ndebug-sha256="+debugHash+"\ndebug-size="+debugBinary.length()+"\n";
        try (ZipOutputStream zip = new ZipOutputStream(destination)) {
            zip.putNextEntry(new ZipEntry("manifest.mint"));
            zip.write(manifest.getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
            checkpoint.reached(Stage.STAGING_ENTRY, "manifest.mint");
            appendEntry(zip, "input.bin", binary, MAX_BINARY, binaryHash, cancel);
            checkpoint.reached(Stage.STAGING_ENTRY, "input.bin");
            appendEntry(zip, "program.mint", program, MAX_PROGRAM, programHash, cancel);
            checkpoint.reached(Stage.STAGING_ENTRY, "program.mint");
            if(debugMetadata!=null){appendEntry(zip,"debug.metadata",debugMetadata,256,metadataHash,cancel);appendEntry(zip,"external-debug.bin",debugBinary,MAX_DEBUG,debugHash,cancel);checkpoint.reached(Stage.STAGING_ENTRY,"external-debug.bin");}
            cancelled(cancel); zip.finish();
        }
    }

    private static String[] parse(String manifest) throws IOException {
        if (manifest.indexOf('\0') >= 0 || !manifest.startsWith("MINT_PROJECT 1\n")) throw new IOException("Unsupported project archive version");
        String[] keys = {"binary-sha256", "binary-size", "program-sha256", "program-size", "name", "raw", "base", "entry", "selected", "listing", "pane","debug-metadata-sha256","debug-metadata-size","debug-sha256","debug-size"};
        String[] values = new String[keys.length]; Set<String> seen = new HashSet<>();
        String[] lines = manifest.split("\n", -1);
        for (int line = 1; line < lines.length; line++) {
            if (line == lines.length - 1 && lines[line].isEmpty()) continue;
            int separator = lines[line].indexOf('=');
            if (separator < 0) throw new IOException("Malformed project manifest");
            String key = lines[line].substring(0, separator); int index = -1;
            for (int i = 0; i < keys.length; i++) if (keys[i].equals(key)) index = i;
            if (index < 0 || !seen.add(key)) throw new IOException("Unknown or duplicate project metadata");
            values[index] = lines[line].substring(separator + 1);
        }
        for(int i=0;i<11;i++)if(values[i]==null)throw new IOException("Missing project metadata");
        if ((seen.size()!=11 && seen.size()!=15) || !values[0].matches("[0-9a-f]{64}") || !values[2].matches("[0-9a-f]{64}") ||
                (seen.size()==15 && (values[11]==null || values[12]==null || values[13]==null || values[14]==null || !values[11].matches("[0-9a-f]{64}") || !values[13].matches("[0-9a-f]{64}"))))
            throw new IOException("Missing project metadata/checksums");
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
        if (name.equals("manifest.mint")) return MAX_MANIFEST;
        if (name.equals("input.bin")) return MAX_BINARY;
        if (name.equals("program.mint")) return MAX_PROGRAM;
        if (name.equals("debug.metadata")) return 256;
        if (name.equals("external-debug.bin")) return MAX_DEBUG;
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
                    File target = name.equals("manifest.mint") ? null : stagedPath(stage, name).toFile();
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
                if (manifest == null || (entries.size() != 3 && entries.size()!=5))
                    throw new IncompleteArchive("members are missing", null);
                requireEnd(tail, members);
            }
            String[] values = parse(new String(manifest, StandardCharsets.UTF_8));
            Metadata metadata = metadata(values);
            File binary = ownedFile(stage.toFile(), "input.bin", MAX_BINARY), program = ownedFile(stage.toFile(), "program.mint", MAX_PROGRAM);
            try {
                if (Long.parseLong(values[1]) != binary.length() || Long.parseLong(values[3]) != program.length())
                    throw new IOException("Project size mismatch");
            } catch (NumberFormatException invalid) { throw new IOException("Invalid project size", invalid); }
            if (!values[0].equals(checksum(binary, cancel)) || !values[2].equals(checksum(program, cancel)))
                throw new IOException("Project checksum mismatch");
            if((values[11]!=null)!=(entries.size()==5))throw new IOException("External debug archive metadata mismatch");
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
            return new Restored(destination.resolve("input.bin").toFile(), metadata);
        } finally {
            try {
                if (!published) {
                    // These are the only files we create in the exact owned staging directory.
                    for (String name : new String[]{"input.bin", "program.mint","debug.metadata","external-debug.bin","program.mint.debug"}) Files.deleteIfExists(stage.resolve(name));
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
