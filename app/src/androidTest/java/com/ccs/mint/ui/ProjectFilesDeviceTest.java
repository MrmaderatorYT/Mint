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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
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
    private static final byte[] CODE = {(byte) 0xe0, 0, (byte) 0x80, (byte) 0xd2, (byte) 0xc0, 3, 0x5f, (byte) 0xd6};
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
        synchronized (settings) {
            for (String name : settings) {
                // A change that is still being written would bring the file back.
                target.getSharedPreferences(name, Context.MODE_PRIVATE).edit().commit();
                target.deleteSharedPreferences(name);
            }
        }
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

        private boolean left;

        Workspace() { instrumentation.runOnMainSync(() -> model.state().observeForever(observer)); }

        Workspace(Consumer<WorkspaceViewModel> open) throws Exception {
            this();
            final WorkspaceViewModel.State state = open(open);
            if (state.phase != WorkspaceViewModel.Phase.READY) {
                close();
                fail(state.phase + ": " + state.message);
            }
        }

        /** Waits for the end of the opening, which can be a failure. */
        WorkspaceViewModel.State open(Consumer<WorkspaceViewModel> open) throws Exception {
            instrumentation.runOnMainSync(() -> open.accept(model));
            return opened();
        }

        WorkspaceViewModel.State opened() throws Exception {
            final WorkspaceViewModel.State state = finished.poll(30, TimeUnit.SECONDS);
            assertNotNull("The project did not open in time", state);
            return state;
        }

        /** Opens a project, but the process ends before anybody sees it. The result is what Android gives to the next one. */
        String openUntilTheProcessEnds(Consumer<WorkspaceViewModel> open) throws Exception {
            final String[] restored = new String[1];
            instrumentation.runOnMainSync(() -> {
                open.accept(model);
                // The result waits for this thread, which has other things to do.
                try { model.worker().submit(() -> {}).get(30, TimeUnit.SECONDS); }
                catch (Exception failure) { throw new AssertionError(failure); }
                assertNull(model.openedProjectId());
                restored[0] = model.projectToRestore();
                leave();
            });
            close();
            return restored[0];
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

        /** The window goes on the main thread, and the thread of the workspace can still work. */
        void leave() {
            if (left) return;
            left = true;
            model.state().removeObserver(observer);
            model.onCleared();
        }

        @Override public void close() throws Exception {
            instrumentation.runOnMainSync(this::leave);
            assertTrue(model.worker().awaitTermination(15, TimeUnit.SECONDS));
        }
    }

    private Workspace create(String name) throws Exception {
        final Path binary = root.resolve(name);
        Files.write(binary, CODE);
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

    private void open(Workspace workspace, File document) throws Exception {
        final WorkspaceViewModel.State state = workspace.open(model -> model.open(context, Uri.fromFile(document), null));
        assertEquals(state.message, WorkspaceViewModel.Phase.READY, state.phase);
    }

    private List<String> listed() throws Exception { return Projects.list(context).stream().map(entry -> entry.name).sorted().toList(); }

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

    /** Looks on the main thread until it is so. False when that takes too long. */
    private boolean happens(BooleanSupplier condition) {
        final long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        final boolean[] now = {false};
        while (!now[0] && System.nanoTime() < end) {
            instrumentation.runOnMainSync(() -> now[0] = condition.getAsBoolean());
            LockSupport.parkNanos(1_000_000);
        }
        return now[0];
    }

    /** The user opens a project a second time, for example from a file manager, or right after leaving it. */
    @Test public void theLastWindowThatOpensAProjectHasIt() throws Exception {
        final String id;
        final AtomicInteger closed = new AtomicInteger();
        try (Workspace first = create("busy.bin"); Workspace second = new Workspace()) {
            id = first.id();
            first.comment("one");
            instrumentation.runOnMainSync(() -> first.model.whenGivenAway(closed::incrementAndGet));

            // The same window goes on with what it has.
            final MintSession session = first.model.session();
            assertEquals(WorkspaceViewModel.Phase.READY, first.open(model -> model.openSavedProject(context, id)).phase);
            assertSame(session, first.model.session());
            first.comment("two");

            // Another one waits until the first has finished its work.
            final CountDownLatch work = new CountDownLatch(1);
            first.model.worker().execute(() -> {
                try { assertTrue(work.await(30, TimeUnit.SECONDS)); }
                catch (InterruptedException stopped) { throw new AssertionError(stopped); }
            });
            // An edit of the user waits too, and the window makes it only in its own session.
            first.model.worker().execute(() -> {
                if (session == first.model.session()) session.edit(0x1000, "comment", "three");
            });
            instrumentation.runOnMainSync(() -> second.model.openSavedProject(context, id));
            assertTrue("The first window was not closed",
                    happens(() -> closed.get() > 0 && second.model.openingPhaseLabel() == R.string.ws_phase_waiting));
            assertNull(first.id());
            assertNull(second.model.session());
            work.countDown();
            assertEquals(WorkspaceViewModel.Phase.READY, second.opened().phase);
            assertNull(first.model.session());
            assertEquals("three", second.comment());
            assertEquals(1, closed.get());

            // The first window opens it again.
            assertEquals(WorkspaceViewModel.Phase.READY, first.open(model -> model.openSavedProject(context, id)).phase);
            assertNull(second.id());
            assertEquals("three", first.comment());
        }
        assertEquals("Nothing was removed", List.of("busy.bin"), listed());
    }

    /** Two touches on one row can start two windows. */
    @Test public void aNewProjectThatStillOpensGoesToTheNextWindow() throws Exception {
        final Path binary = root.resolve("twice.bin");
        Files.write(binary, CODE);
        try (Workspace first = new Workspace(); Workspace second = new Workspace()) {
            final AtomicBoolean asked = new AtomicBoolean(), given = new AtomicBoolean();
            settingsRead = () -> {
                // The first window has the project, but not its settings yet.
                if (asked.getAndSet(true)) return;
                instrumentation.runOnMainSync(() -> second.model.open(context, Uri.fromFile(binary.toFile()), RAW));
                given.set(happens(() -> !first.model.isOpening() && second.model.openingPhaseLabel() == R.string.ws_phase_waiting));
            };
            instrumentation.runOnMainSync(() -> first.model.create(context, Uri.fromFile(binary.toFile()), "twice.bin", RAW));
            assertEquals(WorkspaceViewModel.Phase.READY, second.opened().phase);
            assertTrue("The first window did not stop", given.get());
            assertNull(first.id());
            second.comment("Still there");
        } finally {
            settingsRead = () -> {};
        }
        assertEquals(List.of("twice.bin"), listed());
    }

    /** Android ends a process in the background, and a long analysis is likely to run there. */
    @Test public void aProjectThatWasStillOpeningGoesOnAfterTheProcessEnded() throws Exception {
        final Path binary = root.resolve("large.bin");
        Files.write(binary, CODE);
        final String id = new Workspace().openUntilTheProcessEnds(model -> model.create(context, Uri.fromFile(binary.toFile()), "My name", RAW));
        assertNotNull(id);
        assertTrue(new File(project(id), "program.mint.analysis").delete());
        assertEquals(List.of("My name"), listed());
        try (Workspace workspace = new Workspace(model -> model.openSavedProject(context, id))) {
            assertEquals("My name", workspace.model.name());
            assertEquals(RAW.projectSuffix(), workspace.model.rawConfig().projectSuffix());
            assertEquals("My name.mintproj", save(id).getName());
        }
        assertEquals(List.of("My name"), listed());
    }

    @Test public void aLaterVersionThatWasStillOpeningStaysTheOnlyOne() throws Exception {
        final String first;
        final File file;
        try (Workspace workspace = create("later.bin")) {
            workspace.comment("Sent");
            first = workspace.id();
            file = save(first);
        }
        workElsewhere(file);
        final String later = new Workspace().openUntilTheProcessEnds(model -> model.openSavedProject(context, first));
        assertNotEquals(first, later);
        assertTrue("Nobody has seen the later version yet", project(first).exists());
        assertEquals("One of them is enough for the list", List.of(later),
                Projects.list(context).stream().map(entry -> entry.id).toList());

        // The window that Android restores can ask for the earlier one.
        try (Workspace workspace = new Workspace(model -> model.openSavedProject(context, first))) {
            assertEquals(later, workspace.id());
            assertEquals("Returned", workspace.comment());
            assertFalse(project(first).exists());
        }
        assertEquals(List.of("later.bin"), listed());
        assertEquals(List.of("later.bin.mintproj"), names());
    }

    /** What the user picks is what opens: the project of a file only when it is this file and not a copy of it. */
    @Test public void aPickedDocumentOpensWhatItIs() throws Exception {
        final String first;
        final File file, copy = root.resolve("a copy.mintproj").toFile();
        try (Workspace workspace = create("picked.bin")) {
            workspace.comment("In the file");
            first = workspace.id();
            file = save(first);
            Files.copy(file.toPath(), copy.toPath());
            workspace.comment("Not in the file yet");
        }
        try (Workspace workspace = new Workspace()) {
            open(workspace, file);
            assertEquals(first, workspace.id());
            assertEquals("Not in the file yet", workspace.comment());
        }
        try (Workspace workspace = new Workspace()) {
            open(workspace, copy);
            assertNotEquals(first, workspace.id());
            assertEquals("a copy", workspace.model.name());
            assertEquals("In the file", workspace.comment());
            save(workspace.id());
        }
        save(first);
        assertEquals(List.of("a copy.mintproj", "picked.bin.mintproj"), names());

        // A later version in the place of the file is not a second project.
        workElsewhere(file);
        try (Workspace workspace = new Workspace()) {
            open(workspace, file);
            assertEquals("Returned", workspace.comment());
        }
        assertFalse(project(first).exists());
        assertEquals(List.of("a copy", "picked.bin"), listed());
    }

    /** The list can be older than the first file of a project. */
    @Test public void theFileFollowsItsProjectFromAnOldList() throws Exception {
        final String id;
        final ProjectList.Entry old;
        try (Workspace workspace = create("old.bin")) {
            id = workspace.id();
            old = Projects.list(context).get(0);
            assertNull(old.file);
            save(id);
        }
        ProjectFilesDeviceTest.<Void>await(done -> Projects.rename(context, old, "Another", done));
        assertEquals(List.of("Another.mintproj"), names());
        ProjectFilesDeviceTest.<Void>await(done -> Projects.rename(context, old, "ANOTHER", done));
        assertEquals("Only the capitals changed", List.of("ANOTHER.mintproj"), names());
        assertEquals(ProjectFiles.State.SAVED, Projects.place(project(id)).state());
        ProjectFilesDeviceTest.<Boolean>await(done -> Projects.delete(context, old, done));
        assertEquals(List.of(), names());
        assertFalse(project(id).exists());
    }

    @Test public void anOpeningThatIsCancelledRemovesNothing() throws Exception {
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
            if (model.openingPhaseLabel() == R.string.ws_phase_reading_program) model.cancel();
        });
        final int changes = Projects.changes().getValue();
        instrumentation.runOnMainSync(() -> model.openSavedProject(context, id));
        model.worker().submit(() -> {}).get(30, TimeUnit.SECONDS);
        settingsRead = () -> {};
        instrumentation.runOnMainSync(() -> {
            assertEquals(WorkspaceViewModel.Phase.CANCELED, model.state().getValue().phase);
            assertTrue("The list can show what is gone now", Projects.changes().getValue() > changes);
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
