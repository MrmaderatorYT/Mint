package com.ccs.mint.ui;

import android.content.Context;

import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.rules.ExternalResource;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * Gives a test a folder of its own for the project files. A workspace writes the file of its project by itself, and
 * the folder Documents/Mint belongs to the user of the device.
 *
 * <p>No test may open the start window without this rule: it gives a file to every project that has none yet, and that file
 * would lie among those of the user.
 */
final class ProjectFolderRule extends ExternalResource {
    private final boolean shared;
    private File kept;
    private Path root;
    /** The folder of the user, when this device had none before the test. */
    private File made;

    ProjectFolderRule() { this(false); }

    private ProjectFolderRule(boolean shared) { this.shared = shared; }

    /** A folder inside the real one, for a test that is about the storage of the device itself. */
    static ProjectFolderRule shared() { return new ProjectFolderRule(true); }

    @Override protected void before() throws Exception {
        final Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        kept = Projects.folder;
        if (shared) {
            assumeTrue("Mint may not write files here", Projects.allowed(target));
            made = kept.exists() ? null : kept;
            root = kept.toPath().resolve("device-test-" + UUID.randomUUID());
        } else {
            root = Files.createTempDirectory(target.getCacheDir().toPath(), "mint-folder-");
        }
        Projects.folder = root.toFile();
    }

    /** Before a test removes its projects: nothing reads them any more, and nothing writes beside them. */
    static void await() throws InterruptedException {
        final CountDownLatch written = new CountDownLatch(1);
        Projects.run(() -> null, (nothing, failure) -> written.countDown());
        assertTrue("A project file is not finished", written.await(30, TimeUnit.SECONDS));
    }

    @Override protected void after() {
        try {
            await();
            if (Files.exists(root)) try (Stream<Path> files = Files.walk(root)) {
                for (Path path : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
            }
            // Removes only an empty folder.
            if (made != null) made.delete();
        } catch (Exception failure) {
            throw new AssertionError(failure);
        } finally {
            Projects.folder = kept;
        }
    }
}
