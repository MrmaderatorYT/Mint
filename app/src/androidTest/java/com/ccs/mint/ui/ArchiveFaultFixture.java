package com.ccs.mint.ui;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;

import androidx.lifecycle.Observer;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.core.MintSession;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Comparator;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.Assert.*;

/** A saved raw AArch64 project and a private Mint storage root for archive
 * fault tests. The wrapped context redirects project files and every
 * preference name, so the product code under test never sees the user's
 * projects or settings. */
final class ArchiveFaultFixture {
    static final long ENTRY = 0x1000L;
    static final RawImportConfig RAW = new RawImportConfig("aarch64", ENTRY, ENTRY);
    static final String NAME = "Archive fault fixture";
    static final String NOTE = "Committed before the archive fault";
    static final String PATCH = "20 01 80 d2";
    /** Incompressible bytes after the code, so the archive spans several 64 KiB writes. */
    static final int PADDING = 192 * 1024;

    final Path root, source, files, staging;
    final Context context;
    private final Context target;
    private final String prefix;

    ArchiveFaultFixture(Path root) {
        this.target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        this.root = root;
        this.source = root.resolve("source");
        this.files = root.resolve("files");
        this.staging = root.resolve("staging");
        this.prefix = root.getFileName() + "-";
        final Context base = target;
        final String names = prefix;
        final File filesDir = files.toFile();
        this.context = new ContextWrapper(base) {
            @Override public Context getApplicationContext() { return this; }
            @Override public File getFilesDir() { return filesDir; }
            @Override public SharedPreferences getSharedPreferences(String name, int mode) {
                return base.getSharedPreferences(names + name, mode);
            }
            @Override public boolean deleteSharedPreferences(String name) {
                return base.deleteSharedPreferences(names + name);
            }
        };
    }

    static byte[] input() {
        byte[] bytes = new byte[8 + PADDING];
        byte[] code = {(byte) 0xe0, 0, (byte) 0x80, (byte) 0xd2, (byte) 0xc0, 3, 0x5f, (byte) 0xd6};
        System.arraycopy(code, 0, bytes, 0, code.length);
        byte[] noise = new byte[PADDING];
        new Random(0x5eedL).nextBytes(noise);
        System.arraycopy(noise, 0, bytes, code.length, PADDING);
        return bytes;
    }

    Path projects() { return files.resolve("projects"); }

    void createSourceProject() throws Exception {
        Files.createDirectories(source);
        Files.createDirectories(staging);
        Files.createDirectories(projects());
        Files.write(source.resolve("input.bin"), input());
        try (MintSession session = RAW.open(source.resolve("input.bin").toString())) {
            session.attachProject(source.resolve("program.mint").toString());
            session.analyze();
            session.edit(ENTRY, "name", "archive_fault_entry");
            session.edit(ENTRY, "comment", NOTE);
            session.defineType("ArchiveFaultRecord=struct{tag:u32;size:u32}");
            session.edit(ENTRY, "prototype", "uint64_t(void)");
            session.edit(ENTRY, "patch", PATCH);
        }
    }

    ProjectArchive.Metadata metadata() { return new ProjectArchive.Metadata(NAME, RAW, ENTRY, ENTRY, 2); }

    /** The committed project opened the way the workspace has it open when the user exports. */
    MintSession openSource() throws Exception {
        MintSession session = RAW.open(source.resolve("input.bin").toString());
        try {
            session.attachProject(source.resolve("program.mint").toString());
            session.analyze();
            return session;
        } catch (Exception failure) {
            session.close();
            throw failure;
        }
    }

    /** The patched copy, built by the native exporter alone into a new private file. */
    byte[] patchedExport(MintSession session) throws Exception {
        Path expected = root.resolve("expected-" + java.util.UUID.randomUUID() + ".bin");
        session.exportPatchedCopy(expected.toString());
        byte[] bytes = Files.readAllBytes(expected);
        Files.delete(expected);
        byte[] input = input();
        byte[] patch = {0x20, 0x01, (byte) 0x80, (byte) 0xd2};
        assertEquals(input.length, bytes.length);
        assertArrayEquals("the patch is applied at the entry", patch, java.util.Arrays.copyOf(bytes, 4));
        assertArrayEquals("nothing else differs from the input", java.util.Arrays.copyOfRange(input, 4, input.length),
                java.util.Arrays.copyOfRange(bytes, 4, bytes.length));
        return bytes;
    }

    byte[] patchedExport() throws Exception {
        try (MintSession session = openSource()) { return patchedExport(session); }
    }

    byte[] archive() throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        ProjectArchive.write(bytes, source.toFile(), metadata(), new AtomicBoolean());
        return bytes.toByteArray();
    }

    /** SHA-256 of every authoritative file, keyed by name. */
    static Map<String, String> authoritative(Path project) throws Exception {
        Map<String, String> hashes = new TreeMap<>();
        for (String name : new String[]{"input.bin", "program.mint"})
            hashes.put(name, sha256(Files.readAllBytes(project.resolve(name))));
        return hashes;
    }

    static String sha256(byte[] bytes) throws Exception {
        StringBuilder text = new StringBuilder();
        for (byte value : MessageDigest.getInstance("SHA-256").digest(bytes)) text.append(String.format("%02x", value & 255));
        return text.toString();
    }

    /** The committed edits are readable from the project's files in a fresh session. */
    static void assertEdits(Path project) throws Exception {
        try (MintSession session = RAW.open(project.resolve("input.bin").toString())) {
            session.attachProject(project.resolve("program.mint").toString());
            session.analyze();
            assertEquals("archive_fault_entry", session.annotation(ENTRY, "name"));
            assertEquals(NOTE, session.annotation(ENTRY, "comment"));
            assertEquals("uint64_t(void)", session.annotation(ENTRY, "prototype"));
            assertEquals(PATCH, session.annotation(ENTRY, "patch"));
            assertEquals(PATCH, session.patchReviewBytes(ENTRY, 4));
            assertTrue(session.typesCHeader().contains("ArchiveFaultRecord"));
        }
    }

    /** Names in project storage, hidden ones included. */
    String[] storage() throws Exception {
        try (Stream<Path> paths = Files.list(projects())) {
            return paths.map(path -> path.getFileName().toString()).sorted().toArray(String[]::new);
        }
    }

    String[] stagedBackups() throws Exception {
        try (Stream<Path> paths = Files.list(staging)) {
            return paths.map(path -> path.getFileName().toString())
                    .filter(name -> name.startsWith(ProjectArchive.BACKUP_STAGING_PREFIX)).sorted().toArray(String[]::new);
        }
    }

    /** What exports left in private staging: staged content, previous copies, native temporaries. */
    String[] stagedExports() throws Exception {
        try (Stream<Path> paths = Files.list(staging)) {
            return paths.map(path -> path.getFileName().toString())
                    .filter(name -> name.startsWith(DocumentExport.PREFIX)).sorted().toArray(String[]::new);
        }
    }

    SharedPreferences projectPreferences(String id) { return context.getSharedPreferences("project-" + id, Context.MODE_PRIVATE); }

    /** Runs the workspace open path the user's action runs and waits for its outcome. */
    WorkspaceViewModel.State openThroughWorkspace(java.util.function.Consumer<WorkspaceViewModel> open,
                                                  AtomicReference<String> comment) throws Exception {
        var instrumentation = InstrumentationRegistry.getInstrumentation();
        var result = new AtomicReference<WorkspaceViewModel.State>();
        var finished = new CountDownLatch(1);
        var model = new WorkspaceViewModel();
        Observer<WorkspaceViewModel.State> observer = state -> {
            if (state.phase == WorkspaceViewModel.Phase.READY || state.phase == WorkspaceViewModel.Phase.FAILED) {
                result.compareAndSet(null, state);
                finished.countDown();
            }
        };
        try {
            instrumentation.runOnMainSync(() -> {
                model.state().observeForever(observer);
                open.accept(model);
            });
            assertTrue("The workspace open timed out", finished.await(120, TimeUnit.SECONDS));
            if (comment != null && result.get().phase == WorkspaceViewModel.Phase.READY)
                comment.set(model.worker().submit(() -> model.session().annotation(ENTRY, "comment")).get(30, TimeUnit.SECONDS));
            return result.get();
        } finally {
            instrumentation.runOnMainSync(() -> {
                model.state().removeObserver(observer);
                model.onCleared();
            });
            assertTrue(model.worker().awaitTermination(30, TimeUnit.SECONDS));
        }
    }

    void cleanup() throws Exception {
        File preferences = new File(target.getDataDir(), "shared_prefs");
        File[] stored = preferences.listFiles();
        if (stored != null) {
            for (File file : stored) {
                String name = file.getName();
                if (name.startsWith(prefix) && name.endsWith(".xml"))
                    target.deleteSharedPreferences(name.substring(0, name.length() - 4));
            }
        }
        if (!Files.exists(root, LinkOption.NOFOLLOW_LINKS)) return;
        try (Stream<Path> paths = Files.walk(root)) {
            for (Path path : (Iterable<Path>) paths.sorted(Comparator.reverseOrder())::iterator) Files.delete(path);
        }
    }
}
