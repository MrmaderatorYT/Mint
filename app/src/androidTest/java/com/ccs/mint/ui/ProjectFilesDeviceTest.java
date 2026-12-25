package com.ccs.mint.ui;

import android.app.Instrumentation;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Looper;

import androidx.lifecycle.Observer;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static org.junit.Assert.*;

/**
 * The project files in the storage of the device, which Android shares between the apps: the way of a project from its
 * analysis over the file to another copy of Mint, and what happens when somebody works with the files meanwhile.
 */
@RunWith(AndroidJUnit4.class)
public final class ProjectFilesDeviceTest {
    private static final RawImportConfig RAW = new RawImportConfig("aarch64", 0x1000, 0x1000);
    @Rule public final ProjectFolderRule folder = ProjectFolderRule.shared();
    private final Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();
    private final Context target = instrumentation.getTargetContext();
    private final Set<String> settings = new HashSet<>();
    /** Called on a worker before it gets the settings of a project. */
    private volatile Runnable settingsRead = () -> {};
    private Path root;
    private Context context;

    @Before public void createStorage() throws Exception {
        root = Files.createTempDirectory(target.getCacheDir().toPath(), "mint-files-");
        final String prefix = root.getFileName() + "-";
        context = new ContextWrapper(target) {
            @Override public Context getApplicationContext() { return this; }
            @Override public File getFilesDir() { return root.toFile(); }
            @Override public SharedPreferences getSharedPreferences(String name, int mode) {
                if (!Looper.getMainLooper().isCurrentThread()) settingsRead.run();
                synchronized (settings) { settings.add(prefix + name); }
                return target.getSharedPreferences(prefix + name, mode);
            }
        };
    }

    @After public void removeStorage() throws Exception {
        ProjectFolderRule.await();
        synchronized (settings) { for (String name : settings) target.deleteSharedPreferences(name); }
        try (Stream<Path> files = Files.walk(root)) {
            for (Path path : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
        }
    }

    /** One workspace without its window. */
    private final class Workspace implements AutoCloseable {
        final WorkspaceViewModel model = new WorkspaceViewModel();
        private final LinkedBlockingQueue<WorkspaceViewModel.State> finished = new LinkedBlockingQueue<>();
        private final Observer<WorkspaceViewModel.State> observer = state -> {
            if (state.phase != WorkspaceViewModel.Phase.EMPTY && state.phase != WorkspaceViewModel.Phase.OPENING) finished.add(state);
        };

        Workspace(Consumer<WorkspaceViewModel> open) throws Exception {
            instrumentation.runOnMainSync(() -> {
                model.state().observeForever(observer);
                open.accept(model);
            });
            final WorkspaceViewModel.State state = finished.poll(30, TimeUnit.SECONDS);
            if (state == null || state.phase != WorkspaceViewModel.Phase.READY) {
                close();
                fail(state == null ? "The project did not open in time" : state.phase + ": " + state.message);
            }
        }

        String id() { return model.openedProjectId(); }

        void comment(String text) throws Exception {
            model.worker().submit(() -> model.session().edit(0x1000, "comment", text)).get(10, TimeUnit.SECONDS);
        }

        String comment() throws Exception {
            return model.worker().submit(() -> model.session().annotation(0x1000, "comment")).get(10, TimeUnit.SECONDS);
        }

        long[] statistics() throws Exception {
            return model.worker().submit(() -> {
                final long[] values = new long[MintSession.STAT_COUNT];
                model.session().stats(values);
                return values;
            }).get(10, TimeUnit.SECONDS);
        }

        @Override public void close() throws Exception {
            instrumentation.runOnMainSync(() -> {
                model.state().removeObserver(observer);
                model.onCleared();
            });
            assertTrue(model.worker().awaitTermination(15, TimeUnit.SECONDS));
        }
    }

    private Workspace create(String name) throws Exception {
        final Path binary = root.resolve(name);
        Files.write(binary, new byte[]{(byte) 0xe0, 0, (byte) 0x80, (byte) 0xd2, (byte) 0xc0, 3, 0x5f, (byte) 0xd6});
        return new Workspace(model -> model.create(context, Uri.fromFile(binary.toFile()), name, RAW));
    }

    private interface Request<T> { void run(Projects.Done<T> done); }

    private static <T> T await(Request<T> request) throws Exception {
        final LinkedBlockingQueue<Object[]> answers = new LinkedBlockingQueue<>();
        request.run((result, failure) -> answers.add(new Object[]{result, failure}));
        final Object[] answer = answers.poll(30, TimeUnit.SECONDS);
        assertNotNull("The project files gave no answer", answer);
        if (answer[1] != null) throw new AssertionError(answer[1]);
        @SuppressWarnings("unchecked") final T result = (T) answer[0];
        return result;
    }

    private File save(String id) throws Exception { return await(done -> Projects.save(context, id, done)); }

    private File project(String id) { return root.resolve("projects").resolve(id).toFile(); }

    private static Set<String> members(File file) throws Exception {
        final Set<String> names = new LinkedHashSet<>();
        try (ZipFile zip = new ZipFile(file)) { zip.stream().map(ZipEntry::getName).forEach(names::add); }
        return names;
    }

    private static List<String> names() {
        final String[] names = Projects.folder.list();
        assertNotNull(names);
        return Stream.of(names).sorted().toList();
    }

    @Test public void theAnalysisAndTheEditsTravelInTheFile() throws Exception {
        final long[] analysed;
        final File file;
        final String first;
        try (Workspace workspace = create("travels.bin")) {
            workspace.comment("Written on the first device");
            analysed = workspace.statistics();
            first = workspace.id();
            file = save(first);
        }
        assertEquals("travels.bin.mintproj", file.getName());
        assertEquals(List.of("travels.bin.mintproj"), names());
        assertTrue(members(file).toString(), members(file).containsAll(Set.of("manifest.mint", "input.bin", "program.mint", "analysis.mint")));

        // Another device has the file and nothing else.
        assertTrue(ProjectStore.deleteProject(context, first));
        try (Workspace workspace = new Workspace(model -> model.openProjectFile(context, file))) {
            assertEquals("Written on the first device", workspace.comment());
            assertArrayEquals(analysed, workspace.statistics());
            assertEquals(ProjectFiles.State.SAVED, Projects.place(project(workspace.id())).state());
        }
        assertEquals("Reading wrote nothing", List.of("travels.bin.mintproj"), names());
    }

    /** Another device goes on with a project and sends the file back. */
    private void workElsewhere(File file) throws Exception {
        final File copy = new File(file.getParentFile(), "elsewhere.mintproj");
        Files.copy(file.toPath(), copy.toPath());
        final String second;
        try (Workspace workspace = new Workspace(model -> model.openProjectFile(context, copy))) {
            workspace.comment("Returned");
            second = workspace.id();
            assertEquals(copy, save(second));
        }
        assertTrue(ProjectStore.deleteProject(context, second));
        assertTrue(copy.renameTo(file));
    }

    @Test public void aVersionFromElsewhereCountsOnlyWhenItIsLater() throws Exception {
        final String first, returned;
        final File file;
        try (Workspace workspace = create("returned.bin")) {
            workspace.comment("Sent");
            first = workspace.id();
            file = save(first);
        }
        final byte[] sent = Files.readAllBytes(file.toPath());
        workElsewhere(file);
        assertEquals(new ProjectFiles.Place(ProjectFiles.State.REPLACED, file), Projects.place(project(first)));
        try (Workspace workspace = new Workspace(model -> model.openSavedProject(context, first))) {
            assertEquals("Returned", workspace.comment());
            returned = workspace.id();
            assertNotEquals(first, returned);
            assertFalse("The earlier version is no project any more", project(first).exists());
            assertEquals(new ProjectFiles.Place(ProjectFiles.State.SAVED, file), Projects.place(project(returned)));
        }

        // The version that was sent is a backup now, and the edits after it stay.
        Files.write(file.toPath(), sent);
        try (Workspace workspace = new Workspace(model -> model.openSavedProject(context, returned))) {
            assertEquals("Returned", workspace.comment());
            assertEquals(new File(file.getParentFile(), "returned.bin (2).mintproj"), save(workspace.id()));
        }
        assertArrayEquals(sent, Files.readAllBytes(file.toPath()));
    }

    @Test public void anOpeningThatIsCancelledAtItsEndRemovesNothing() throws Exception {
        final String id;
        final File file;
        try (Workspace workspace = create("kept.bin")) {
            workspace.comment("Sent");
            id = workspace.id();
            file = save(id);
        }
        workElsewhere(file);
        final byte[] version = Files.readAllBytes(file.toPath());

        final WorkspaceViewModel model = new WorkspaceViewModel();
        settingsRead = () -> instrumentation.runOnMainSync(() -> {
            if (model.openingPhaseLabel() == R.string.ws_phase_preparing) model.cancel();
        });
        instrumentation.runOnMainSync(() -> model.openSavedProject(context, id));
        model.worker().submit(() -> {}).get(30, TimeUnit.SECONDS);
        settingsRead = () -> {};
        instrumentation.runOnMainSync(() -> {
            assertEquals(WorkspaceViewModel.Phase.CANCELED, model.state().getValue().phase);
            model.onCleared();
        });
        assertTrue(model.worker().awaitTermination(15, TimeUnit.SECONDS));

        assertArrayEquals(new String[]{id}, root.resolve("projects").toFile().list());
        assertEquals(new ProjectFiles.Place(ProjectFiles.State.REPLACED, file), Projects.place(project(id)));
        assertArrayEquals(version, Files.readAllBytes(file.toPath()));
        assertEquals(List.of("kept.bin.mintproj"), names());
    }

    @Test public void aLaterVersionReplacesTheFileInOnePiece() throws Exception {
        try (Workspace workspace = create("replaced.bin")) {
            workspace.comment("one");
            final File file = save(workspace.id());
            // Whoever reads the file while it is replaced keeps the whole version that was there.
            try (InputStream earlier = Files.newInputStream(file.toPath())) {
                final byte[] before = Files.readAllBytes(file.toPath());
                workspace.comment("two, and longer than the first one was");
                assertEquals(ProjectFiles.State.BEHIND, Projects.place(project(workspace.id())).state());
                assertEquals(file, save(workspace.id()));
                assertArrayEquals(before, read(earlier));
                assertFalse(java.util.Arrays.equals(before, Files.readAllBytes(file.toPath())));
            }
            assertEquals(ProjectFiles.State.SAVED, Projects.place(project(workspace.id())).state());
            assertEquals(List.of("replaced.bin.mintproj"), names());
        }
    }

    @Test public void theFileCanBeRenamedAndRemovedMeanwhile() throws Exception {
        try (Workspace workspace = create("moved.bin")) {
            workspace.comment("one");
            final File file = save(workspace.id()), renamed = new File(file.getParentFile(), "by hand.mintproj");
            assertTrue(file.renameTo(renamed));
            workspace.comment("two");
            assertEquals("The project follows its file", renamed, save(workspace.id()));
            assertEquals(List.of("by hand.mintproj"), names());

            assertTrue(renamed.delete());
            assertEquals(ProjectFiles.State.NONE, Projects.place(project(workspace.id())).state());
            assertEquals("two", workspace.comment());
            assertEquals(renamed, save(workspace.id()));
        }
    }

    @Test public void anotherAppReadsTheSharedFile() throws Exception {
        try (Workspace workspace = create("shared.bin")) {
            workspace.comment("For somebody else");
            final Uri uri = await(done -> Projects.share(context, workspace.id(), null, done));
            assertEquals("content", uri.getScheme());
            assertEquals("shared.bin.mintproj", WorkspaceViewModel.displayName(target, uri));
            try (InputStream shared = target.getContentResolver().openInputStream(uri)) {
                assertNotNull(shared);
                assertArrayEquals(Files.readAllBytes(new File(Projects.folder, "shared.bin.mintproj").toPath()), read(shared));
            }
        }
    }

    private static byte[] read(InputStream input) throws Exception {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final byte[] buffer = new byte[1 << 16];
        for (int count; (count = input.read(buffer)) >= 0; ) bytes.write(buffer, 0, count);
        return bytes.toByteArray();
    }
}
