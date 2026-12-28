package com.ccs.mint.ui;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.*;

public class ProjectManagementTest {
    @Rule public final TemporaryFolder folder = new TemporaryFolder();

    @Test public void savedDateComesFromProgramAndSizeIncludesPrivateFilesOnly() throws Exception {
        Path project = folder.newFolder("project").toPath();
        Path external = Files.write(folder.newFile("unrelated").toPath(), new byte[10]);
        Path binary = Files.write(project.resolve("input.bin"), new byte[8]);
        Path program = Files.write(project.resolve("program.mint"), new byte[20]);
        Files.write(project.resolve("program.mint.analysis"), new byte[32]);
        Files.createSymbolicLink(project.resolve("unrelated"), external);
        Files.setLastModifiedTime(binary, FileTime.fromMillis(40000));
        Files.setLastModifiedTime(program, FileTime.fromMillis(70000));

        ProjectStore.ProjectDetails details = ProjectStore.inspectProject(project);
        assertEquals(60, details.bytes);
        assertEquals(70000, details.savedAt);
        assertFalse(details.unusableProgram);

        Files.delete(program);
        details = ProjectStore.inspectProject(project);
        assertEquals(40, details.bytes);
        assertEquals(0, details.savedAt);
        Files.createSymbolicLink(program, external);
        assertTrue(ProjectStore.inspectProject(project).unusableProgram);
    }

    @Test public void sameInputKeepsItsEditsWhileOtherMappingsAndClonesStayIndependent() throws Exception {
        File root = folder.newFolder("projects");
        byte[] original = {3, 1, 4};
        ProjectStore.InputSource data = () -> new ByteArrayInputStream(original);
        AtomicBoolean cancelled = new AtomicBoolean();
        File imported = ProjectStore.copyInput(root, data, cancelled, null, "");
        Path program = Files.write(imported.getParentFile().toPath().resolve("program.mint"), new byte[]{5});

        assertEquals(imported, ProjectStore.copyInput(root, data, cancelled, null, ""));
        assertArrayEquals(new byte[]{5}, Files.readAllBytes(program));
        File mapped = ProjectStore.copyInput(root, data, cancelled, null, "-raw-x64-10-10");
        File clone = ProjectStore.copyInput(root, data, cancelled, "clone-example", "");
        assertNotEquals(imported.getParentFile(), mapped.getParentFile());
        assertNotEquals(imported.getParentFile(), clone.getParentFile());
        assertArrayEquals(original, Files.readAllBytes(mapped.toPath()));
        assertArrayEquals(original, Files.readAllBytes(clone.toPath()));
        assertFalse(new File(clone.getParentFile(), "program.mint").exists());
    }

    @Test public void aNewProjectOfTheSameFileStartsWithoutTheEditsOfTheOthers() throws Exception {
        File root = folder.newFolder("projects");
        byte[] original = {3, 1, 4};
        ProjectStore.InputSource data = () -> new ByteArrayInputStream(original);
        AtomicBoolean cancelled = new AtomicBoolean();
        File first = ProjectStore.copyAnother(root, data, cancelled, "");
        assertFalse(ProjectStore.isStarted(first.getParentFile()));
        // Nobody opened it yet, so it is as good as a new one.
        assertEquals(first, ProjectStore.copyAnother(root, data, cancelled, ""));
        Path edits = Files.write(first.getParentFile().toPath().resolve("program.mint"), new byte[]{5});
        Files.setLastModifiedTime(edits, FileTime.fromMillis(10000));

        File second = ProjectStore.copyAnother(root, data, cancelled, "");
        assertNotEquals(first, second);
        assertArrayEquals(original, Files.readAllBytes(second.toPath()));
        assertFalse(ProjectStore.isStarted(second.getParentFile()));
        File mapped = ProjectStore.copyAnother(root, data, cancelled, "-raw-x86-64-0-0");
        assertTrue(mapped.getParentFile().getName().endsWith("-raw-x86-64-0-0"));
        assertEquals(4, root.listFiles().length + 1);
        assertArrayEquals(new byte[]{5}, Files.readAllBytes(edits));
    }

    @Test public void openingAFileGoesOnWithItsProjectOfTheLatestEdits() throws Exception {
        File root = folder.newFolder("projects");
        byte[] original = {3, 1, 4};
        ProjectStore.InputSource data = () -> new ByteArrayInputStream(original);
        AtomicBoolean cancelled = new AtomicBoolean();
        File first = ProjectStore.copyInput(root, data, cancelled, null, "");
        Path edits = Files.write(first.getParentFile().toPath().resolve("program.mint"), new byte[]{5});
        Files.setLastModifiedTime(edits, FileTime.fromMillis(10000));
        // A project from a file has the bytes under a name of its own.
        Path restored = Files.createDirectory(root.toPath().resolve(first.getParentFile().getName() + "-restored-1"));
        Files.write(restored.resolve("input.bin"), original);
        Path later = Files.write(restored.resolve("program.mint"), new byte[]{6});
        Files.setLastModifiedTime(later, FileTime.fromMillis(20000));
        assertEquals(restored.resolve("input.bin").toFile().getCanonicalFile(), ProjectStore.copyInput(root, data, cancelled, null, ""));
        Files.setLastModifiedTime(edits, FileTime.fromMillis(30000));
        assertEquals(first, ProjectStore.copyInput(root, data, cancelled, null, ""));
        // Another mapping of the same bytes is another program.
        assertTrue(ProjectStore.copyInput(root, data, cancelled, null, "-raw-arm-0-0").getParentFile().getName().endsWith("-raw-arm-0-0"));
        assertEquals("nothing is left of the copies", 3, root.listFiles().length);
    }

    private static ProjectStore.Lease acquire(File root, Path input, Runnable wanted) throws Exception {
        return ProjectStore.acquire(root, input.toFile(), new AtomicBoolean(), wanted);
    }

    /** Runs until it has to wait. */
    private static <T> FutureTask<T> waiting(Callable<T> work) throws Exception {
        FutureTask<T> task = new FutureTask<>(work);
        Thread thread = new Thread(task);
        thread.start();
        while (thread.getState() != Thread.State.TIMED_WAITING) {
            assertFalse("It did not wait", task.isDone());
            Thread.sleep(1);
        }
        return task;
    }

    private Path activeProject(File root) throws IOException {
        return Files.write(Files.createDirectory(root.toPath().resolve("active")).resolve("input.bin"), new byte[]{7});
    }

    @Test public void aProjectGoesFromOneWorkspaceToTheNext() throws Exception {
        File root = folder.newFolder("projects");
        Path input = activeProject(root);
        AtomicInteger wanted = new AtomicInteger();
        ProjectStore.Lease first = acquire(root, input, wanted::incrementAndGet);
        assertEquals(0, wanted.get());
        FutureTask<ProjectStore.Lease> second = waiting(() -> acquire(root, input, () -> {}));
        Thread.sleep(250);
        assertEquals("It is told once, however long the other one waits", 1, wanted.get());
        assertFalse("The first workspace has not closed the project", second.isDone());
        assertThrows(ProjectStore.InUse.class, () -> ProjectStore.deleteProject(root, "active"));
        synchronized (ProjectStore.class) {
            first.close();
            assertThrows("The second workspace gets the project next", ProjectStore.InUse.class, () -> ProjectStore.deleteProject(root, "active"));
        }
        try (ProjectStore.Lease lease = second.get(10, TimeUnit.SECONDS)) {
            first.close();
            assertThrows(ProjectStore.InUse.class, () -> ProjectStore.deleteProject(root, "active"));
        }
        assertEquals(1, wanted.get());
        assertTrue(ProjectStore.deleteProject(root, "active"));
    }

    @Test public void aCancelledWorkspaceGetsNoProject() throws Exception {
        File root = folder.newFolder("projects");
        Path input = activeProject(root);
        try (ProjectStore.Lease first = acquire(root, input, () -> {})) {
            AtomicBoolean cancelled = new AtomicBoolean();
            FutureTask<ProjectStore.Lease> second = waiting(() -> ProjectStore.acquire(root, input.toFile(), cancelled, () -> {}));
            cancelled.set(true);
            assertThrows(ExecutionException.class, () -> second.get(10, TimeUnit.SECONDS));
            assertThrows(ProjectStore.InUse.class, () -> ProjectStore.deleteProject(root, "active"));
        }
        assertTrue(ProjectStore.deleteProject(root, "active"));
    }

    @Test public void deletionWaitsForTheWorkspaceAndKeepsOtherProjectsAndReferences() throws Exception {
        File root = folder.newFolder("projects");
        Path active = Files.createDirectory(root.toPath().resolve("active"));
        Path input = Files.write(active.resolve("input.bin"), new byte[]{7});
        Files.write(active.resolve("program.mint"), new byte[]{8});
        Path other = Files.createDirectory(root.toPath().resolve("other"));
        Path otherInput = Files.write(other.resolve("input.bin"), new byte[]{9});
        Files.createSymbolicLink(active.resolve("reference"), other);
        try (ProjectStore.Lease lease = acquire(root, input, () -> {})) {
            assertThrows(IOException.class, () -> ProjectStore.deleteProject(root, "active"));
            assertTrue(Files.exists(active.resolve("program.mint")));
            Files.createSymbolicLink(root.toPath().resolve("alias"), other);
            assertThrows(IOException.class, () -> ProjectStore.deleteProject(root, "alias"));
            assertThrows(IOException.class, () -> ProjectStore.deleteProject(root, "../other"));
        }
        assertTrue(ProjectStore.deleteProject(root, "active"));
        assertFalse(Files.exists(active));
        assertArrayEquals(new byte[]{9}, Files.readAllBytes(otherInput));
        assertThrows(IOException.class, () -> acquire(root, input, () -> {}));
    }

    @Test public void archiveChecksSpaceAndNeverOpensNonemptyDestinationForWriting() throws Exception {
        File project = folder.newFolder("project");
        Files.write(project.toPath().resolve("input.bin"), new byte[100]);
        Files.write(project.toPath().resolve("program.mint"), new byte[100]);
        long required = ProjectArchive.stagingSpaceRequired(project);
        assertTrue(required > 200);
        ProjectArchive.InsufficientSpace failure = assertThrows(ProjectArchive.InsufficientSpace.class,
                () -> ProjectArchive.requireSpace(required, required - 1));
        assertEquals(required, failure.required);
        assertEquals(required - 1, failure.available);
        ProjectArchive.requireSpace(required, required);

        File staged = folder.newFile("staged.mintproj");
        byte[] content = {1, 2, 3};
        Files.write(staged.toPath(), content);
        AtomicBoolean openedWriter = new AtomicBoolean();
        ByteArrayOutputStream destination = new ByteArrayOutputStream();
        ProjectArchive.DestinationWriter writer = () -> {
            openedWriter.set(true);
            return destination;
        };
        assertThrows(ProjectArchive.DestinationNotEmpty.class, () ->
                ProjectArchive.copyToNewDestination(staged, () -> new ByteArrayInputStream(new byte[]{9}), writer));
        assertThrows(IOException.class, () ->
                ProjectArchive.copyToNewDestination(staged, () -> null, writer));
        assertFalse(openedWriter.get());
        ProjectArchive.copyToNewDestination(staged, () -> new ByteArrayInputStream(new byte[0]), writer);
        assertTrue(openedWriter.get());
        assertArrayEquals(content, destination.toByteArray());
    }
}
