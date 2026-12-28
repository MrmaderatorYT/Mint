package com.ccs.mint.ui;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Comparator;
import java.util.concurrent.atomic.AtomicBoolean;import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.*;

public class ProjectArchiveTest {
    private Path directory, project, restored;
    @Before public void before() throws Exception {
        directory = Files.createTempDirectory("mint-archive-unit-");
        project = Files.createDirectory(directory.resolve("source"));
        restored = Files.createDirectory(directory.resolve("restored"));
        Files.write(project.resolve("input.bin"), new byte[]{1, 2, 3, 4});
        Files.write(project.resolve("program.mint"), "MINTPR03 annotations".getBytes(StandardCharsets.UTF_8));
    }
    @After public void after() throws Exception {
        try (Stream<Path> files = Files.walk(directory)) {
            for (Path path : (Iterable<Path>) files.sorted(Comparator.reverseOrder())::iterator) Files.delete(path);
        }
    }
    private byte[] archive(ProjectArchive.Metadata metadata) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        ProjectArchive.write(bytes, project.toFile(), metadata, new AtomicBoolean());
        return bytes.toByteArray();
    }
    private ProjectArchive.Metadata metadata() { return new ProjectArchive.Metadata("Проєкт ☘", null, -1, Long.MIN_VALUE, 2); }
    private byte[] changed(byte[] source, String name, byte[] replacement) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipInputStream input = new ZipInputStream(new ByteArrayInputStream(source)); ZipOutputStream output = new ZipOutputStream(bytes)) {
            ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                output.putNextEntry(new ZipEntry(entry.getName()));
                if (entry.getName().equals(name)) output.write(replacement);
                else { byte[] buffer = new byte[4096]; int count; while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count); }
                output.closeEntry(); input.closeEntry();
            }
        }
        return bytes.toByteArray();
    }
    /** SHA-256 of every regular file under a directory, keyed by relative path.
     * A negative case compares the whole map before and after, so "the rejected
     * archive wrote nothing outside its stage" is a statement about neighbours
     * rather than about an empty listing. */
    private java.util.Map<String, String> neighbours(Path root) throws Exception {
        java.util.Map<String, String> hashes = new java.util.TreeMap<>();
        try (Stream<Path> paths = Files.walk(root)) {
            for (Path path : (Iterable<Path>) paths::iterator)
                if (Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS))
                    hashes.put(root.relativize(path).toString(), sha(Files.readAllBytes(path)));
        }
        return hashes;
    }
    /** A foreign file and a foreign directory already sit in the destination. */
    private void foreign() throws Exception {
        Files.write(restored.resolve("input.bin"), new byte[]{9, 9});
        Path occupied = Files.createDirectory(restored.resolve("deadbeef-restored-0000"));
        Files.write(occupied.resolve("program.mint"), new byte[]{8});
    }
    private void rejects(byte[] bytes) throws Exception {
        final java.util.Map<String, String> before = neighbours(restored);
        try { ProjectArchive.restore(new ByteArrayInputStream(bytes), restored.toFile(), new AtomicBoolean(), null); fail("invalid archive accepted"); }
        catch (IOException expected) { assertNotNull(expected.getMessage()); }
        assertEquals(before, neighbours(restored));
    }
    private void rejectsWith(byte[] bytes, String message) throws Exception {
        final java.util.Map<String, String> before = neighbours(restored);
        try { ProjectArchive.restore(new ByteArrayInputStream(bytes), restored.toFile(), new AtomicBoolean(), null); fail("invalid archive accepted"); }
        catch (IOException expected) { assertTrue(expected.getMessage(), expected.getMessage().contains(message)); }
        assertEquals(before, neighbours(restored));
    }
    private void accepts(byte[] bytes) throws Exception {
        final java.util.Map<String, String> before = neighbours(restored);
        ProjectArchive.Restored result = ProjectArchive.restore(
                new ByteArrayInputStream(bytes), restored.toFile(), null, null);
        assertEquals("the published project's two files are the only new entries",
                2, neighbours(restored).size() - before.size());
        assertArrayEquals(Files.readAllBytes(project.resolve("program.mint")),
                Files.readAllBytes(result.binary.toPath().getParent().resolve("program.mint")));
        for (java.util.Map.Entry<String, String> entry : before.entrySet())
            assertEquals("foreign neighbour changed: " + entry.getKey(), entry.getValue(),
                    neighbours(restored).get(entry.getKey()));
    }
    /** A hand-written ZIP whose local headers carry real sizes and CRC, so the
     * declared size the reader sees is the one a test chose. ZipOutputStream
     * always emits a data descriptor, which hides the declared fields. */
    private static final class Zip {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private final ByteArrayOutputStream directory = new ByteArrayOutputStream();
        private int members;
        Zip add(String name, byte[] content) throws Exception { return add(name, content, content.length); }
        Zip add(String name, byte[] content, long declared) throws Exception {
            byte[] data = deflate(content);
            java.util.zip.CRC32 crc = new java.util.zip.CRC32(); crc.update(content);
            byte[] encoded = name.getBytes(StandardCharsets.UTF_8);
            long offset = out.size();
            u32(0x04034b50); u16(20); u16(0); u16(8); u16(0); u16(0);
            u32(crc.getValue()); u32(data.length); u32(declared);
            u16(encoded.length); u16(0);
            out.write(encoded); out.write(data);
            // The matching central-directory record, as a real writer emits it.
            u32To(directory, 0x02014b50); u16To(directory, 20); u16To(directory, 20); u16To(directory, 0);
            u16To(directory, 8); u16To(directory, 0); u16To(directory, 0);
            u32To(directory, crc.getValue()); u32To(directory, data.length); u32To(directory, declared);
            u16To(directory, encoded.length); u16To(directory, 0); u16To(directory, 0); u16To(directory, 0);
            u16To(directory, 0); u32To(directory, 0); u32To(directory, offset);
            directory.write(encoded);
            members++;
            return this;
        }
        private static byte[] deflate(byte[] content) {
            java.util.zip.Deflater deflater = new java.util.zip.Deflater(
                    java.util.zip.Deflater.DEFAULT_COMPRESSION, true);
            deflater.setInput(content); deflater.finish();
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            while (!deflater.finished()) data.write(buffer, 0, deflater.deflate(buffer));
            deflater.end();
            return data.toByteArray();
        }
        private void u16(int value) { out.write(value); out.write(value >>> 8); }
        private void u32(long value) { u16((int) (value & 0xffff)); u16((int) (value >>> 16) & 0xffff); }
        /** Members, central directory and end record: a sequential reader stops
         * at the directory, and the restore checks the directory and the end
         * record against what it read. */
        byte[] build() {
            ByteArrayOutputStream archive = new ByteArrayOutputStream();
            byte[] body = out.toByteArray(); archive.write(body, 0, body.length);
            byte[] listing = directory.toByteArray(); archive.write(listing, 0, listing.length);
            u32To(archive, 0x06054b50); u16To(archive, 0); u16To(archive, 0);
            u16To(archive, members); u16To(archive, members);
            u32To(archive, listing.length); u32To(archive, body.length); u16To(archive, 0);
            return archive.toByteArray();
        }
        private static void u16To(ByteArrayOutputStream stream, int value) {
            stream.write(value & 0xff); stream.write((value >>> 8) & 0xff);
        }
        private static void u32To(ByteArrayOutputStream stream, long value) {
            stream.write((int) (value & 0xff)); stream.write((int) ((value >>> 8) & 0xff));
            stream.write((int) ((value >>> 16) & 0xff)); stream.write((int) ((value >>> 24) & 0xff));
        }
    }

    private byte[] validManifest(byte[] binary, byte[] program) throws Exception {
        return ("MINT_PROJECT 1\n" + "binary-sha256=" + sha(binary) + "\nbinary-size=" + binary.length +
                "\nprogram-sha256=" + sha(program) + "\nprogram-size=" + program.length +
                "\nname=" + Base64.getEncoder().encodeToString("control".getBytes(StandardCharsets.UTF_8)) +
                "\nraw=\nbase=0\nentry=0\nselected=0\nlisting=0\npane=0\n").getBytes(StandardCharsets.UTF_8);
    }
    /** A complete archive whose only writer difference from ProjectArchive.write
     * is the honest local size header, which lets a test make it dishonest. */
    private Zip validZip() throws Exception {
        byte[] binary = Files.readAllBytes(project.resolve("input.bin"));
        byte[] program = Files.readAllBytes(project.resolve("program.mint"));
        return new Zip().add("manifest.mint", validManifest(binary, program))
                .add("input.bin", binary).add("program.mint", program);
    }

    @Test public void explicitFileHeadersRestoreAndLeaveForeignNeighbours() throws Exception {
        foreign();
        accepts(validZip().build());
        try (Stream<Path> entries = Files.list(restored)) {
            assertEquals("two foreign neighbours plus one published project", 3, entries.count());
        }
    }
    @Test public void traversalAndNonPlainEntryNamesRejected() throws Exception {
        foreign();
        byte[] binary = Files.readAllBytes(project.resolve("input.bin"));
        for (String name : new String[]{"../escape", "../../escape", "/absolute/input.bin",
                                        "sub/input.bin", "..\\escape", "./input.bin", "..", "."}) {
            final java.util.Map<String, String> before = neighbours(directory);
            try {
                ProjectArchive.restore(new ByteArrayInputStream(new Zip().add(name, binary).build()),
                        restored.toFile(), null, null);
                fail("accepted entry name " + name);
            } catch (IOException expected) {
                // Containment first: nothing may appear beside the stage, neither
                // in its parent, in project storage nor at an absolute path.
                assertEquals("written outside the stage for " + name, before, neighbours(directory));
                assertFalse(name, Files.exists(restored.resolve("escape")));
                assertTrue(name, expected.getMessage().contains("not a plain file name"));
            }
        }
    }
    @Test public void directoryRecordRejected() throws Exception {
        foreign();
        rejectsWith(new Zip().add("sub/", new byte[0]).build(), "directory entries are not supported");
    }
    @Test public void duplicateEntryRejectedInsteadOfLastOneWinning() throws Exception {
        foreign();
        byte[] binary = Files.readAllBytes(project.resolve("input.bin"));
        byte[] program = Files.readAllBytes(project.resolve("program.mint"));
        byte[] stale = new byte[]{(byte) 0xde, (byte) 0xad};
        // Same name, identical bytes: the count check cannot see it, so it would
        // be written twice over one staging file.
        rejectsWith(validZip().add("input.bin", binary).build(), "Duplicate archive entry: input.bin");
        // Same name, different bytes, and the manifest hashes the *second* copy:
        // dropping the duplicate check would publish the impostor silently.
        rejectsWith(new Zip().add("manifest.mint", validManifest(binary, program))
                .add("input.bin", stale).add("input.bin", binary).add("program.mint", program)
                .build(), "Duplicate archive entry: input.bin");
    }
    @Test public void declaredSizeAboveTheLimitRefusedBeforeInflating() throws Exception {
        foreign();
        byte[] binary = Files.readAllBytes(project.resolve("input.bin"));
        byte[] program = Files.readAllBytes(project.resolve("program.mint"));
        // 512 MiB + 1 declared for a four-byte entry: only the header says so.
        rejectsWith(new Zip().add("manifest.mint", validManifest(binary, program))
                .add("input.bin", binary, 512L * 1024 * 1024 + 1).add("program.mint", program)
                .build(), "declares more than its limit");
    }
    @Test public void actualBytesAboveTheDeclaredSizeStillRejected() throws Exception {
        foreign();
        byte[] binary = Files.readAllBytes(project.resolve("input.bin"));
        byte[] program = Files.readAllBytes(project.resolve("program.mint"));
        rejectsWith(new Zip().add("manifest.mint", validManifest(binary, program), 10)
                .add("input.bin", binary).add("program.mint", program).build(), "invalid entry size");
    }
    @Test public void decompressionBombStopsAtTheInflatedLimit() throws Exception {
        foreign();
        byte[] binary = Files.readAllBytes(project.resolve("input.bin"));
        byte[] program = Files.readAllBytes(project.resolve("program.mint"));
        // A manifest of one mebibyte of zeros, declared as one kibibyte. The
        // manifest is the entry with the smallest ceiling (16 KiB), so only the
        // streaming counter can stop it: the declared header stays under the
        // limit and the JDK size complaint only arrives once the whole entry has
        // already been inflated.
        byte[] bomb = new byte[1024 * 1024];
        byte[] archive = new Zip().add("manifest.mint", bomb, 1024)
                .add("input.bin", binary).add("program.mint", program).build();
        assertTrue("the payload really is a ratio bomb", archive.length < bomb.length / 100);
        rejectsWith(archive, "exceeds decompressed limit");
    }
    @Test public void truncatedEntryRejected() throws Exception {
        foreign();
        // Why not cut the header? A cut some way into the last entry's data is
        // what makes the decompressor meet EOF mid-entry: it must not hand back
        // a silently short file. The trailing padding is skipped on purpose.
        byte[] incompressible = new byte[8192];
        new java.util.Random(1).nextBytes(incompressible);
        byte[] bytes = new Zip().add("manifest.mint", validManifest(
                        Files.readAllBytes(project.resolve("input.bin")), incompressible))
                .add("input.bin", incompressible).build();
        byte[] torn = new byte[bytes.length - 4096 - 64];
        System.arraycopy(bytes, 0, torn, 0, torn.length);
        try { ProjectArchive.restore(new ByteArrayInputStream(torn), restored.toFile(), null, null); fail("torn archive accepted"); }
        catch (IOException expected) { assertNotNull(expected.getMessage()); }
        assertEquals(2, neighbours(restored).size());
    }
    @Test public void unchangedFileListMeansNothingOutsideTheDestination() throws Exception {
        foreign();
        java.util.Map<String, String> before = neighbours(directory);
        rejectsWith(new Zip().add("../escape", new byte[]{7}).build(), "not a plain file name");
        assertEquals(before, neighbours(directory));
    }

    @Test public void roundTripPreservesAllAuthoritativeBytesAndNavigation() throws Exception {
        byte[] bytes = archive(metadata());
        ProjectArchive.Restored result = ProjectArchive.restore(new ByteArrayInputStream(bytes), restored.toFile(), new AtomicBoolean(), (files, meta) -> {
            assertTrue(new File(files, "program.mint").isFile()); assertEquals("Проєкт ☘", meta.name);
        });
        assertEquals(-1, result.metadata.selected); assertEquals(Long.MIN_VALUE, result.metadata.listing); assertEquals(2, result.metadata.pane);
        assertArrayEquals(Files.readAllBytes(project.resolve("input.bin")), Files.readAllBytes(result.binary.toPath()));
        assertArrayEquals(Files.readAllBytes(project.resolve("program.mint")), Files.readAllBytes(result.binary.toPath().getParent().resolve("program.mint")));
    }
    @Test public void rawMappingPreservesExactUnsignedAddresses() throws Exception {
        RawImportConfig raw = new RawImportConfig("x86-64", Long.MIN_VALUE, Long.MIN_VALUE + 1);
        ProjectArchive.Restored result = ProjectArchive.restore(new ByteArrayInputStream(archive(new ProjectArchive.Metadata("raw", raw, 0, 0, 0))), restored.toFile(), null, null);
        assertEquals(raw.architecture, result.metadata.raw.architecture); assertEquals(raw.baseAddress, result.metadata.raw.baseAddress);
        assertTrue(result.binary.getParentFile().getName().endsWith(raw.projectSuffix()));
    }
    @Test public void bigEndianRawSurvivesBackup() throws Exception {
        RawImportConfig raw = new RawImportConfig("aarch64:be", 0x1000, 0x1000);
        ProjectArchive.Restored result = ProjectArchive.restore(new ByteArrayInputStream(archive(new ProjectArchive.Metadata("raw be", raw, 0, 0, 0))), restored.toFile(), null, null);
        assertTrue(result.metadata.raw.bigEndian);
        assertEquals(raw.projectSuffix(), result.metadata.raw.projectSuffix());
    }
    @Test public void explicitMachOSliceSelectionSurvivesBackup()throws Exception {
        RawImportConfig slice=RawImportConfig.machOSlice("x86-64");ProjectArchive.Restored result=ProjectArchive.restore(new ByteArrayInputStream(archive(new ProjectArchive.Metadata("fat slice",slice,1,1,0))),restored.toFile(),null,null);
        assertTrue(result.metadata.raw.machOSlice);assertEquals("x86-64",result.metadata.raw.decoderId());assertTrue(result.binary.getParentFile().getName().endsWith("-macho-x86-64"));
    }
    private static final ProjectArchive.Facts FACTS = new ProjectArchive.Facts("Файл ☘.so", "ELF64", "arm64", 1234);

    /** The file of a project, as Mint keeps it in the folder of the user. */
    private byte[] saved() throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        String[] version = ProjectArchive.writeProject(bytes, project.toFile(), metadata(), FACTS, new AtomicBoolean());
        assertArrayEquals(new String[]{sha(new byte[]{1, 2, 3, 4}), ProjectArchive.edits(project.toFile())}, version);
        assertTrue(version[1].startsWith(sha(Files.readAllBytes(project.resolve("program.mint")))));
        return bytes.toByteArray();
    }

    private String manifest(byte[] archive) throws Exception {
        try (ZipInputStream input = new ZipInputStream(new ByteArrayInputStream(archive))) {
            assertEquals("manifest.mint", input.getNextEntry().getName());
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test public void aProjectFileCarriesItsAnalysisAndWhatAListShows() throws Exception {
        byte[] analysis = "derived state".getBytes(StandardCharsets.UTF_8);
        Files.write(project.resolve("program.mint.analysis"), analysis);
        addDebug();
        byte[] archive = saved();
        ProjectArchive.Header header = ProjectArchive.peek(new ByteArrayInputStream(archive));
        assertEquals("Проєкт ☘", header.metadata().name);
        assertEquals(FACTS, header.facts());
        assertEquals(sha(new byte[]{1, 2, 3, 4}), header.binary());
        assertEquals(4, header.binarySize());
        assertTrue(header.analyzed());

        ProjectArchive.Restored result = ProjectArchive.restore(new ByteArrayInputStream(archive), restored.toFile(), null, null);
        assertEquals(FACTS, result.facts);
        Path directory = result.binary.toPath().getParent();
        assertEquals("the project is the version of its file", header.edits(), ProjectArchive.edits(directory.toFile()));
        assertArrayEquals(analysis, Files.readAllBytes(directory.resolve("program.mint.analysis")));
        assertEquals("input, edits, analysis, debug file and its binding", 5, neighbours(directory).size());
    }

    @Test public void aProjectFileNeedsNoAnalysis() throws Exception {
        byte[] archive = saved();
        assertFalse(ProjectArchive.peek(new ByteArrayInputStream(archive)).analyzed());
        accepts(archive);
    }

    /** Version 0.9 reads only the first version, and people keep such backups. */
    @Test public void aBackupStaysReadableByEarlierVersions() throws Exception {
        Files.write(project.resolve("program.mint.analysis"), new byte[]{1});
        byte[] archive = archive(metadata());
        assertTrue(manifest(archive).startsWith("MINT_PROJECT 1\n"));
        assertFalse(manifest(archive).contains("analysis"));
        accepts(archive);
        ProjectArchive.Header header = ProjectArchive.peek(new ByteArrayInputStream(archive));
        assertEquals(ProjectArchive.Facts.NONE, header.facts());
        assertFalse(header.analyzed());
    }

    @Test public void anAnalysisThatDoesNotFitTheProjectFileIsRefused() throws Exception {
        Files.write(project.resolve("program.mint.analysis"), new byte[]{1, 2, 3});
        byte[] archive = saved();
        rejectsWith(changed(archive, "analysis.mint", new byte[]{1, 2, 4}), "Saved analysis checksum mismatch");
        rejectsWith(changed(archive, "analysis.mint", new byte[]{1, 2}), "Saved analysis size mismatch");
        String manifest = manifest(archive);
        String unannounced = manifest.replaceAll("analysis-[a-z0-9]+=.*\n", "");
        rejectsWith(changed(archive, "manifest.mint", unannounced.getBytes(StandardCharsets.UTF_8)), "Saved analysis does not match");
        rejectsWith(changed(archive, "manifest.mint", manifest.replaceAll("analysis-size=.*\n", "").getBytes(StandardCharsets.UTF_8)), "Missing project metadata");
        rejectsWith(changed(archive, "manifest.mint", manifest.replaceAll("format=.*\n", "").getBytes(StandardCharsets.UTF_8)), "Missing project metadata");
        rejectsWith(changed(archive, "manifest.mint", manifest.replace("PROJECT 2", "PROJECT 1").getBytes(StandardCharsets.UTF_8)), "Unknown or duplicate");
        rejectsWith(changed(archive, "manifest.mint", manifest.replace("format=ELF64", "format=<b>").getBytes(StandardCharsets.UTF_8)), "Invalid project description");
    }

    @Test public void aNewerProjectFileIsNamedAsSuch() throws Exception {
        byte[] newer = changed(saved(), "manifest.mint", "MINT_PROJECT 3\n".getBytes(StandardCharsets.UTF_8));
        assertThrows(ProjectArchive.UnsupportedVersion.class, () -> ProjectArchive.peek(new ByteArrayInputStream(newer)));
        rejectsWith(newer, "Unsupported project archive version");
    }

    @Test public void otherFilesAreNoProjects() throws Exception {
        ByteArrayOutputStream apk = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(apk)) {
            zip.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            zip.write(new byte[100]);
            zip.closeEntry();
        }
        for (byte[] other : new byte[][]{apk.toByteArray(), {}, {0x7f, 'E', 'L', 'F', 2, 1, 1}, {'P', 'K', 3, 4}, new byte[4096]})
            assertNull(ProjectArchive.peek(new ByteArrayInputStream(other)));
        byte[] archive = saved();
        assertThrows(ProjectArchive.IncompleteArchive.class, () -> ProjectArchive.peek(new ByteArrayInputStream(archive, 0, 120)));
    }

    @Test public void aDescriptionLeavesOutWhatAManifestCannotHold() {
        assertEquals(new ProjectArchive.Facts("a.so", "Mach-O64", "", 0), ProjectArchive.Facts.of("a.so", "Mach-O64", "two words", -5));
        assertEquals(ProjectArchive.Facts.NONE, ProjectArchive.Facts.of(null, null, null, 0));
        assertEquals(ProjectArchive.Facts.NONE, ProjectArchive.Facts.of("a\0b", "line\nbreak", "x".repeat(33), 0));
        assertEquals("", ProjectArchive.Facts.of("ї".repeat(1025), "", "", 0).input());
        assertThrows(IllegalArgumentException.class, () -> new ProjectArchive.Facts("", "a b", "", 0));
    }

    @Test public void repeatedImportNeverOverwritesExistingProject() throws Exception {
        byte[] bytes = archive(metadata());
        ProjectArchive.Restored first = ProjectArchive.restore(new ByteArrayInputStream(bytes), restored.toFile(), null, null);
        Files.write(first.binary.toPath().getParent().resolve("program.mint"), new byte[]{42});
        ProjectArchive.Restored second = ProjectArchive.restore(new ByteArrayInputStream(bytes), restored.toFile(), null, null);
        assertNotEquals(first.binary.getParent(), second.binary.getParent());
        assertArrayEquals(new byte[]{42}, Files.readAllBytes(first.binary.toPath().getParent().resolve("program.mint")));
    }
    @Test public void modifiedBinaryChecksumRejected() throws Exception { rejects(changed(archive(metadata()), "input.bin", new byte[]{9, 2, 3, 4})); }
    @Test public void modifiedProgramChecksumRejected() throws Exception { rejects(changed(archive(metadata()), "program.mint", new byte[]{9})); }
    @Test public void nativeValidationFailurePublishesNothing() throws Exception {
        try { ProjectArchive.restore(new ByteArrayInputStream(archive(metadata())), restored.toFile(), null, (files, meta) -> { throw new IOException("native Program rejected"); }); fail(); }
        catch (IOException expected) { assertEquals("native Program rejected", expected.getMessage()); }
        try (Stream<Path> paths = Files.list(restored)) { assertEquals(0, paths.count()); }
    }
    @Test public void pathTraversalEntryRejectedWithoutWritingOutsideStage() throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) { zip.putNextEntry(new ZipEntry("../escape")); zip.write(7); zip.closeEntry(); }
        rejects(bytes.toByteArray()); assertFalse(Files.exists(directory.resolve("escape")));
    }
    @Test public void unexpectedExecutableEntryRejected() throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) { zip.putNextEntry(new ZipEntry("plugin.so")); zip.write(7); zip.closeEntry(); }
        rejects(bytes.toByteArray());
    }
    @Test public void oversizedManifestRejected() throws Exception { rejects(changed(archive(metadata()), "manifest.mint", new byte[16385])); }
    @Test public void incompleteArchiveRejected() throws Exception { rejects(new byte[]{1, 2, 3}); }
    @Test public void cancellationPublishesNothing() throws Exception {
        try { ProjectArchive.restore(new ByteArrayInputStream(archive(metadata())), restored.toFile(), new AtomicBoolean(true), null); fail(); }
        catch (IOException expected) { assertTrue(expected.getMessage().contains("cancelled")); }
        try (Stream<Path> paths = Files.list(restored)) { assertEquals(0, paths.count()); }
    }
    @Test public void symbolicProjectInputsRejected() throws Exception {
        Files.delete(project.resolve("input.bin")); Files.createSymbolicLink(project.resolve("input.bin"), project.resolve("program.mint"));
        try { archive(metadata()); fail(); } catch (IOException expected) { assertTrue(expected.getMessage().contains("non-regular")); }
    }
    private String sha(byte[] bytes)throws Exception {
        StringBuilder out=new StringBuilder();for(byte value:java.security.MessageDigest.getInstance("SHA-256").digest(bytes))out.append(String.format(java.util.Locale.ROOT,"%02x",value&255));return out.toString();
    }
    private String addDebug()throws Exception {
        byte[] bytes={5,6,7,8};String hash=sha(bytes);
        Files.write(project.resolve("program.mint.debug."+hash+".bin"),bytes);
        Files.write(project.resolve("program.mint.debug"),("MINT_DEBUG 1\n"+sha(Files.readAllBytes(project.resolve("input.bin")))+"\n"+hash+"\n0\n").getBytes(StandardCharsets.US_ASCII));return hash;
    }
    @Test public void externalDebugSurvivesArchiveAndNativeValidation()throws Exception {
        String hash=addDebug();ProjectArchive.Restored result=ProjectArchive.restore(new ByteArrayInputStream(archive(metadata())),restored.toFile(),null,(files,meta)->{
            assertTrue(new File(files,"program.mint.debug").isFile());assertArrayEquals(new byte[]{5,6,7,8},Files.readAllBytes(new File(files,"program.mint.debug."+hash+".bin").toPath()));
        });assertTrue(new File(result.binary.getParentFile(),"program.mint.debug").isFile());
    }
    @Test public void modifiedExternalDebugPublishesNothing()throws Exception {addDebug();rejects(changed(archive(metadata()),"external-debug.bin",new byte[]{9}));}
    @Test public void modifiedDebugBindingPublishesNothing()throws Exception {addDebug();rejects(changed(archive(metadata()),"debug.metadata",new byte[]{9}));}
    @Test public void mismatchedExternalDebugSourceCannotBeExported()throws Exception {
        addDebug();Files.write(project.resolve("input.bin"),new byte[]{9});try{archive(metadata());fail();}catch(IOException expected){assertTrue(expected.getMessage().contains("binding mismatch"));}
    }

    // ---- fault injection: archive write, restore read-back and storage ----

    /** Storage that fills up mid-archive. `spend` throws before writing the tail,
     * so the destination is a genuinely partial prefix of the archive. */
    private static final class FullDisk extends FilterOutputStream {
        private int allowance;
        FullDisk(OutputStream target, int allowance) { super(target); this.allowance = allowance; }
        @Override public void write(int value) throws IOException { spend(1); out.write(value); }
        @Override public void write(byte[] data, int offset, int length) throws IOException {
            spend(length); out.write(data, offset, length);
        }
        private void spend(int count) throws IOException {
            if (allowance - count < 0) throw new IOException("disk full");
            allowance -= count;
        }
    }

    /** A copy the content provider tore down halfway through the read. */
    private static final class Disconnected extends InputStream {
        private final byte[] source; private int position, allowance;
        Disconnected(byte[] source, int allowance) { this.source = source; this.allowance = allowance; }
        @Override public int read() throws IOException {
            final byte[] one = new byte[1];
            return read(one, 0, 1) < 0 ? -1 : one[0] & 255;
        }
        @Override public int read(byte[] data, int offset, int length) throws IOException {
            if (position >= source.length) return -1;
            if (allowance <= 0) throw new IOException("provider disconnected");
            final int count = Math.min(Math.min(length, allowance), source.length - position);
            System.arraycopy(source, position, data, offset, count);
            position += count; allowance -= count;
            return count;
        }
    }

    /** Flips one bit of the CRC-32 the streaming reader actually verifies. Entries
     * written through ZipOutputStream carry a data descriptor, so the header CRC is
     * zero and the trailing descriptor is the one read back. The manifest hashes
     * still match; only the entry CRC catches this. */
    private byte[] corruptCrc(byte[] source, String name) throws Exception {
        byte[] bytes = source.clone();
        final byte[] header = "PK\u0003\u0004".getBytes(StandardCharsets.ISO_8859_1);
        final byte[] descriptor = "PK\u0007\u0008".getBytes(StandardCharsets.ISO_8859_1);
        int at = 0;
        while ((at = indexOf(bytes, header, at)) >= 0) {
            final int nameLength = u16(bytes, at + 26), extraLength = u16(bytes, at + 28);
            final int nameStart = at + 30;
            if (new String(bytes, nameStart, nameLength, StandardCharsets.UTF_8).equals(name)) {
                final int end = indexOf(bytes, descriptor, nameStart + nameLength + extraLength);
                assertTrue("data descriptor for " + name, end > 0);
                bytes[end + 4] ^= 1;  // CRC-32 in the data descriptor
                return bytes;
            }
            at = nameStart + nameLength + extraLength;
        }
        throw new IllegalStateException("archive entry not found: " + name);
    }
    private static int u16(byte[] data, int at) { return (data[at] & 255) | ((data[at + 1] & 255) << 8); }
    private static int indexOf(byte[] data, byte[] pattern, int from) {
        outer:
        for (int i = from; i + pattern.length <= data.length; i++) {
            for (int j = 0; j < pattern.length; j++) if (data[i + j] != pattern[j]) continue outer;
            return i;
        }
        return -1;
    }

    @Test public void fullDestinationFailsWithoutTouchingTheProject() throws Exception {
        Path target = restored.resolve("backup.mintproj");
        byte[] binary = Files.readAllBytes(project.resolve("input.bin"));
        byte[] program = Files.readAllBytes(project.resolve("program.mint"));
        try (OutputStream file = new FileOutputStream(target.toFile())) {
            try { ProjectArchive.write(new FullDisk(file, 200), project.toFile(), metadata(), null); fail("partial archive accepted"); }
            catch (IOException expected) { assertTrue(expected.getMessage().contains("disk full")); }
        }
        assertTrue(Files.size(target) > 0);
        assertArrayEquals(binary, Files.readAllBytes(project.resolve("input.bin")));
        assertArrayEquals(program, Files.readAllBytes(project.resolve("program.mint")));
        // A caller that stages through a temporary retries at the same name.
        try (OutputStream file = new FileOutputStream(target.toFile())) {
            ProjectArchive.write(file, project.toFile(), metadata(), null);
        }
        ProjectArchive.Restored result = ProjectArchive.restore(
                new ByteArrayInputStream(Files.readAllBytes(target)), restored.toFile(), null, null);
        assertArrayEquals(binary, Files.readAllBytes(result.binary.toPath()));
        assertArrayEquals(program, Files.readAllBytes(result.binary.toPath().getParent().resolve("program.mint")));
    }

    @Test public void providerDisconnectDuringRestorePublishesNothing() throws Exception {
        byte[] bytes = archive(metadata());
        try { ProjectArchive.restore(new Disconnected(bytes, bytes.length / 2), restored.toFile(), null, null); fail("torn archive accepted"); }
        catch (IOException expected) { assertTrue(expected.getMessage().contains("provider disconnected")); }
        try (Stream<Path> paths = Files.list(restored)) { assertEquals(0, paths.count()); }
        // The staging directory of the dead attempt is gone, so the retry has a clean shelf.
        ProjectArchive.Restored result = ProjectArchive.restore(
                new ByteArrayInputStream(bytes), restored.toFile(), null, null);
        assertArrayEquals(Files.readAllBytes(project.resolve("input.bin")), Files.readAllBytes(result.binary.toPath()));
    }

    @Test public void deniedProjectStoragePublishesNothing() throws Exception {
        File storage = restored.toFile();
        assertTrue(storage.setWritable(false));
        try {
            ProjectArchive.restore(new ByteArrayInputStream(archive(metadata())), storage, null, null);
            fail("read-only storage accepted");
        } catch (IOException expected) { assertNotNull(expected.getMessage()); }
        finally { assertTrue(storage.setWritable(true)); }
        ProjectArchive.Restored result = ProjectArchive.restore(
                new ByteArrayInputStream(archive(metadata())), storage, null, null);
        assertTrue(result.binary.isFile());
    }

    @Test public void corruptEntryCrcRejected() throws Exception {
        try {
            ProjectArchive.restore(new ByteArrayInputStream(corruptCrc(archive(metadata()), "program.mint")),
                    restored.toFile(), null, null);
            fail("corrupt entry accepted");
        } catch (IOException expected) {
            assertTrue(expected.getMessage().toLowerCase(java.util.Locale.ROOT).contains("crc"));
        }
        try (Stream<Path> paths = Files.list(restored)) { assertEquals(0, paths.count()); }
    }

    // ---- STATE-02: torn backups, provider transfers and interrupted restores ----

    private static long u32(byte[] data, int at) { return u16(data, at) | ((long) u16(data, at + 2) << 16); }
    /** Offset of the central directory, read from the end record Mint wrote. */
    private static int directoryOffset(byte[] archive) {
        int end = archive.length - 22;
        assertEquals(0x06054b50L, u32(archive, end));
        return (int) u32(archive, end + 16);
    }
    private static int count(Path storage) throws Exception {
        try (Stream<Path> paths = Files.list(storage)) { return (int) paths.count(); }
    }
    private static java.util.List<String> names(Path storage) throws Exception {
        try (Stream<Path> paths = Files.list(storage)) {
            return paths.map(path -> path.getFileName().toString()).sorted().collect(java.util.stream.Collectors.toList());
        }
    }
    private Path staging() throws Exception { return Files.createDirectories(directory.resolve("staging")); }

    /** Before STATE-02 every prefix from the central directory on restored: each
     * member was complete and verified, and the sequential reader treats a
     * missing header as the end. Now no prefix of a backup restores. */
    @Test public void everyTornPrefixOfABackupIsRefusedAsIncomplete() throws Exception {
        byte[] archive = archive(metadata());
        int central = directoryOffset(archive);
        assertTrue(central > 0 && central < archive.length - 22);
        for (int length = 0; length < archive.length; length++) {
            try {
                ProjectArchive.restore(new ByteArrayInputStream(java.util.Arrays.copyOf(archive, length)),
                        restored.toFile(), null, null);
                fail("a backup torn at byte " + length + " of " + archive.length + " restored");
            } catch (ProjectArchive.IncompleteArchive expected) {
                assertTrue(expected.getMessage().startsWith("Incomplete project archive"));
            }
            assertEquals("a torn copy at " + length + " left something in project storage", 0, count(restored));
        }
        ProjectArchive.Restored whole = ProjectArchive.restore(new ByteArrayInputStream(archive), restored.toFile(), null, null);
        assertArrayEquals(Files.readAllBytes(project.resolve("program.mint")),
                Files.readAllBytes(whole.binary.toPath().resolveSibling("program.mint")));
    }
    @Test public void bytesAfterTheEndRecordAreRefused() throws Exception {
        byte[] archive = archive(metadata());
        rejects(java.util.Arrays.copyOf(archive, archive.length + 1));
        byte[] twice = java.util.Arrays.copyOf(archive, archive.length * 2);
        System.arraycopy(archive, 0, twice, archive.length, archive.length);
        rejects(twice);
    }
    @Test public void endRecordsThatDisagreeWithTheMembersAreRefused() throws Exception {
        byte[] archive = archive(metadata());
        int central = directoryOffset(archive);
        byte[] crc = archive.clone(); crc[central + 16] ^= 1;
        rejectsWith(crc, "central directory does not match archive member manifest.mint");
        byte[] counted = archive.clone(); counted[archive.length - 22 + 8] ^= 1;
        rejectsWith(counted, "end record does not describe this archive");
        byte[] moved = archive.clone(); moved[archive.length - 22 + 16] ^= 1;
        rejectsWith(moved, "end record does not describe this archive");
        accepts(archive);
    }

    /** A destination in a plain file with switchable provider behaviour. It
     * starts empty, like a document the system picker just created. */
    private static class FileDestination implements ProjectArchive.Destination {
        final Path file;
        long failAfter = -1, keepOnly = -1;
        boolean removable = true;
        int removals, writers;
        FileDestination(Path file) { this.file = file; }
        @Override public InputStream openRead() throws IOException { return Files.newInputStream(file); }
        @Override public OutputStream openWrite() throws IOException {
            writers++;
            return new FilterOutputStream(Files.newOutputStream(file)) {
                long written;
                @Override public void write(int value) throws IOException { write(new byte[]{(byte) value}, 0, 1); }
                @Override public void write(byte[] data, int offset, int length) throws IOException {
                    if (failAfter >= 0 && written + length > failAfter) {
                        int fits = (int) Math.max(0, failAfter - written);
                        out.write(data, offset, fits); written += fits;
                        throw new IOException("write failed: ENOSPC (No space left on device)");
                    }
                    int kept = keepOnly < 0 ? length : (int) Math.max(0, Math.min(length, keepOnly - written));
                    out.write(data, offset, kept); written += length;
                }
            };
        }
        @Override public boolean remove() {
            removals++;
            try { return removable && Files.deleteIfExists(file); } catch (IOException failure) { return false; }
        }
        @Override public long available() { return -1; }
    }
    private FileDestination emptyDestination() throws Exception {
        return new FileDestination(Files.createFile(directory.resolve("backup-" + java.util.UUID.randomUUID() + ".mintproj")));
    }
    private void backup(ProjectArchive.Destination destination, AtomicBoolean cancel,
                        ProjectArchive.Checkpoint checkpoint) throws Exception {
        ProjectArchive.backup(project.toFile(), metadata(), staging().toFile(), destination, cancel, checkpoint);
    }

    @Test public void backupPublishesOnlyAVerifiedCompleteCopy() throws Exception {
        FileDestination destination = emptyDestination();
        java.util.Map<String, String> source = neighbours(project);
        java.util.List<String> stages = new java.util.ArrayList<>();
        backup(destination, new AtomicBoolean(), (stage, detail) -> stages.add(stage + (detail == null ||
                stage == ProjectArchive.Stage.STAGED ? "" : " " + detail)));
        assertEquals(java.util.Arrays.asList("STAGING_ENTRY manifest.mint", "STAGING_ENTRY input.bin",
                "STAGING_ENTRY program.mint", "STAGED", "DESTINATION_OPENED", "DESTINATION_CLOSED",
                "DESTINATION_VERIFIED"), stages);
        assertEquals(1, destination.writers);
        assertEquals(0, destination.removals);
        assertEquals(source, neighbours(project));
        assertEquals("the private staged archive is removed", 0, count(staging()));
        accepts(Files.readAllBytes(destination.file));
    }
    @Test public void aFullDestinationAfterOpeningRemovesTheTornCopy() throws Exception {
        FileDestination destination = emptyDestination();
        destination.failAfter = 100;
        java.util.Map<String, String> source = neighbours(project);
        ProjectArchive.IncompleteDestination failure = assertThrows(ProjectArchive.IncompleteDestination.class,
                () -> backup(destination, new AtomicBoolean(), ProjectArchive.Checkpoint.NONE));
        assertTrue(failure.removed);
        assertTrue(failure.getCause().getMessage(), failure.getCause().getMessage().contains("ENOSPC"));
        assertEquals(1, destination.removals);
        assertFalse(Files.exists(destination.file));
        assertEquals(source, neighbours(project));
        assertEquals(0, count(staging()));
    }
    @Test public void aTornCopyThatCannotBeRemovedIsReportedAndNeverRestores() throws Exception {
        FileDestination destination = emptyDestination();
        destination.failAfter = 300;
        destination.removable = false;
        ProjectArchive.IncompleteDestination failure = assertThrows(ProjectArchive.IncompleteDestination.class,
                () -> backup(destination, new AtomicBoolean(), ProjectArchive.Checkpoint.NONE));
        assertFalse(failure.removed);
        assertEquals(300, Files.size(destination.file));
        try {
            ProjectArchive.restore(Files.newInputStream(destination.file), restored.toFile(), null, null);
            fail("the torn copy restored");
        } catch (ProjectArchive.IncompleteArchive expected) { assertEquals(0, count(restored)); }
    }
    @Test public void aProviderThatSilentlyDropsBytesFailsTheReadBack() throws Exception {
        FileDestination destination = emptyDestination();
        destination.keepOnly = 64;
        ProjectArchive.IncompleteDestination failure = assertThrows(ProjectArchive.IncompleteDestination.class,
                () -> backup(destination, new AtomicBoolean(), ProjectArchive.Checkpoint.NONE));
        assertTrue(failure.getCause() instanceof ProjectArchive.DestinationMismatch);
        assertTrue(failure.removed);
        assertFalse(Files.exists(destination.file));
    }
    @Test public void failuresBeforeWritingNeverTouchOrRemoveTheDestination() throws Exception {
        FileDestination occupied = emptyDestination();
        Files.write(occupied.file, new byte[]{9});
        assertThrows(ProjectArchive.DestinationNotEmpty.class,
                () -> backup(occupied, new AtomicBoolean(), ProjectArchive.Checkpoint.NONE));
        assertArrayEquals(new byte[]{9}, Files.readAllBytes(occupied.file));
        assertEquals(0, occupied.writers);
        assertEquals(0, occupied.removals);
        FileDestination denied = new FileDestination(emptyDestination().file) {
            @Override public OutputStream openWrite() { writers++; throw new SecurityException("write grant revoked"); }
        };
        assertThrows(SecurityException.class, () -> backup(denied, new AtomicBoolean(), ProjectArchive.Checkpoint.NONE));
        assertEquals(0, denied.removals);
        assertEquals(0, Files.size(denied.file));
        assertEquals(0, count(staging()));
    }
    @Test public void cancellingAfterTheDestinationOpensRemovesIt() throws Exception {
        FileDestination destination = emptyDestination();
        AtomicBoolean cancel = new AtomicBoolean();
        ProjectArchive.IncompleteDestination failure = assertThrows(ProjectArchive.IncompleteDestination.class,
                () -> backup(destination, cancel, (stage, detail) -> {
                    if (stage == ProjectArchive.Stage.DESTINATION_OPENED) cancel.set(true);
                }));
        assertTrue(failure.getCause().getMessage().contains("cancelled"));
        assertTrue(failure.removed);
        assertFalse(Files.exists(destination.file));
    }
    @Test public void backupSweepRemovesOnlyDeadStagedArchives() throws Exception {
        Path staging = staging();
        Files.write(staging.resolve("mint-project-1.mintproj"), new byte[]{1});
        Files.write(staging.resolve("unrelated.mintproj"), new byte[]{2});
        Files.write(staging.resolve("mint-export-1.bin"), new byte[]{3});
        assertEquals(1, ProjectArchive.sweepBackupStaging(staging.toFile()));
        assertEquals(java.util.Arrays.asList("mint-export-1.bin", "unrelated.mintproj"), names(staging));
        FileDestination destination = emptyDestination();
        backup(destination, new AtomicBoolean(), (stage, detail) -> {
            if (stage != ProjectArchive.Stage.STAGED) return;
            assertEquals("a running backup keeps its staged archive", 0,
                    ProjectArchive.sweepBackupStaging(staging.toFile()));
            assertTrue(Files.isRegularFile(staging.resolve(detail)));
        });
        accepts(Files.readAllBytes(destination.file));
    }

    /** Records adoption calls and checks the ordering the publication relies on. */
    private static final class RecordingAdoption implements ProjectArchive.Adoption {
        final java.util.List<String> events = new java.util.ArrayList<>();
        final Path projects;
        RecordingAdoption(Path projects) { this.projects = projects; }
        @Override public void prepare(String id, ProjectArchive.Metadata metadata) {
            assertFalse("settings must be durable before the project appears", Files.exists(projects.resolve(id)));
            events.add("prepare " + id);
        }
        @Override public void abandon(String id) { events.add("abandon " + id); }
    }

    @Test public void restorePreparesSettingsBeforePublishingFromAHiddenStage() throws Exception {
        RecordingAdoption adoption = new RecordingAdoption(restored);
        java.util.List<String> stages = new java.util.ArrayList<>();
        ProjectArchive.Restored result = ProjectArchive.restore(new ByteArrayInputStream(archive(metadata())),
                restored.toFile(), null, (stage, meta) -> {
                    assertTrue(stage.getName().startsWith(ProjectArchive.RESTORE_STAGING_PREFIX));
                    assertFalse("a stage is never a saved project", ProjectStore.listable(stage.getName()));
                    assertEquals("a sweep during a running restore leaves its stage", 0,
                            ProjectArchive.sweepRestoreStaging(restored.toFile(), adoption));
                    assertTrue(new File(stage, "program.mint").isFile());
                }, adoption, (stage, detail) -> stages.add(stage.name()));
        String id = result.binary.getParentFile().getName();
        assertEquals(java.util.Arrays.asList("RESTORE_ENTRY", "RESTORE_ENTRY", "RESTORE_ENTRY",
                "RESTORE_VALIDATED", "RESTORE_PREPARED", "RESTORE_PUBLISHED"), stages);
        assertEquals(java.util.Collections.singletonList("prepare " + id), adoption.events);
        assertEquals("no stage and no journal stay", java.util.Collections.singletonList(id), names(restored));
    }
    @Test public void aRestoreThatFailsAfterPreparingAbandonsItsSettings() throws Exception {
        RecordingAdoption adoption = new RecordingAdoption(restored);
        try {
            ProjectArchive.restore(new ByteArrayInputStream(archive(metadata())), restored.toFile(), null, null,
                    adoption, (stage, detail) -> {
                        if (stage == ProjectArchive.Stage.RESTORE_PREPARED) throw new IOException("storage went away");
                    });
            fail("the failed publication was reported as a restore");
        } catch (IOException expected) { assertEquals("storage went away", expected.getMessage()); }
        assertEquals(2, adoption.events.size());
        String id = adoption.events.get(0).substring("prepare ".length());
        assertEquals("abandon " + id, adoption.events.get(1));
        assertEquals(0, count(restored));
    }

    @Test public void cancellingAfterSettingsPreparationAbandonsThemBeforePublication() throws Exception {
        RecordingAdoption adoption = new RecordingAdoption(restored);
        AtomicBoolean cancel = new AtomicBoolean();
        IOException error = assertThrows(IOException.class, () -> ProjectArchive.restore(
                new ByteArrayInputStream(archive(metadata())), restored.toFile(), cancel, null,
                adoption, (stage, detail) -> {
                    if (stage == ProjectArchive.Stage.RESTORE_PREPARED) cancel.set(true);
                }));
        assertTrue(error.getMessage().contains("cancelled"));
        assertEquals(2, adoption.events.size());
        String id = adoption.events.get(0).substring("prepare ".length());
        assertEquals("abandon " + id, adoption.events.get(1));
        assertEquals(0, count(restored));
    }
    @Test public void sweepRemovesWhatADeadRestoreLeftAndNothingElse() throws Exception {
        Path live = Files.createDirectory(restored.resolve("aa-restored-live"));
        Files.write(live.resolve("input.bin"), new byte[]{1});
        Path dead = Files.createDirectory(restored.resolve(".import-project-123"));
        Files.write(dead.resolve("input.bin"), new byte[]{2});
        Files.write(restored.resolve(".import-project-123.target"), "bb-restored-dead".getBytes(StandardCharsets.US_ASCII));
        // Published, then the process died before the journal was removed.
        Files.write(restored.resolve(".import-project-456.target"), "aa-restored-live".getBytes(StandardCharsets.US_ASCII));
        Path legacy = Files.createDirectory(restored.resolve("import-project-789"));
        Files.write(legacy.resolve("input.bin"), new byte[]{3});
        Path foreign = Files.createDirectory(restored.resolve(".import-project-999"));
        Files.createDirectory(foreign.resolve("unexpected"));
        assertFalse(ProjectStore.listable("import-project-789"));
        assertFalse(ProjectStore.listable(".import-project-123"));
        assertTrue(ProjectStore.listable("aa-restored-live"));
        RecordingAdoption adoption = new RecordingAdoption(restored);
        assertEquals(4, ProjectArchive.sweepRestoreStaging(restored.toFile(), adoption));
        assertEquals(java.util.Collections.singletonList("abandon bb-restored-dead"), adoption.events);
        assertEquals(java.util.Arrays.asList(".import-project-999", "aa-restored-live"), names(restored));
        assertArrayEquals(new byte[]{1}, Files.readAllBytes(live.resolve("input.bin")));
        assertTrue("a stage holding something Mint never writes stays hidden, untraversed",
                Files.isDirectory(foreign.resolve("unexpected")));
    }
}
