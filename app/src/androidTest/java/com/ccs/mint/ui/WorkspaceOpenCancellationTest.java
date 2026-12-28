package com.ccs.mint.ui;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;

import androidx.lifecycle.Observer;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.core.MintSession;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class WorkspaceOpenCancellationTest {
    /** The folder Documents/Mint belongs to the user of the device. */
    @org.junit.Rule public final ProjectFolderRule projectFolder = new ProjectFolderRule();

    @Test public void cancelledReplacementKeepsActiveWorkspaceAndCannotPublishAfterNextOpen() throws Exception {
        var instrumentation = InstrumentationRegistry.getInstrumentation();
        Context target = instrumentation.getTargetContext();
        Path root = Files.createTempDirectory(target.getCacheDir().toPath(), "mint-cancel-open-");
        RawImportConfig raw = new RawImportConfig("aarch64", 0x1000, 0x1000);
        String original = "original" + raw.projectSuffix();
        String abandoned = "abandoned" + raw.projectSuffix();
        String replacement = "replacement" + raw.projectSuffix();
        String prefix = root.getFileName() + "-";
        var reopening = new CountDownLatch(1);
        var releaseReopen = new CountDownLatch(1);
        Context fixture = new ContextWrapper(target) {
            @Override public Context getApplicationContext() { return this; }
            @Override public File getFilesDir() { return root.toFile(); }
            @Override public SharedPreferences getSharedPreferences(String name, int mode) {
                if (name.equals("project-" + abandoned)) {
                    reopening.countDown();
                    try {
                        if (!releaseReopen.await(10, TimeUnit.SECONDS)) throw new AssertionError("Fixture gate timed out");
                    } catch (InterruptedException failure) {
                        Thread.currentThread().interrupt();
                        throw new AssertionError(failure);
                    }
                }
                return target.getSharedPreferences(prefix + name, mode);
            }
        };
        var model = new WorkspaceViewModel();
        var completions = new LinkedBlockingQueue<WorkspaceViewModel.State>();
        Observer<WorkspaceViewModel.State> observer = current -> {
            if (current.phase != WorkspaceViewModel.Phase.EMPTY && current.phase != WorkspaceViewModel.Phase.OPENING) {
                completions.add(current);
            }
        };
        try {
            for (String id : new String[]{original, abandoned, replacement}) {
                Path project = Files.createDirectories(root.resolve("projects").resolve(id));
                Path input = project.resolve("input.bin");
                Files.write(input, new byte[]{(byte) 0xe0, 0, (byte) 0x80, (byte) 0xd2,
                        (byte) 0xc0, 3, 0x5f, (byte) 0xd6});
                assertTrue(target.getSharedPreferences(prefix + "project-" + id, Context.MODE_PRIVATE)
                        .edit().putString("name", id).putString("raw_arch", raw.architecture)
                        .putLong("raw_base", raw.baseAddress).putLong("raw_entry", raw.entryAddress).commit());
            }
            instrumentation.runOnMainSync(() -> {
                model.state().observeForever(observer);
                model.openSavedProject(fixture, original);
            });
            assertCompletion(completions, WorkspaceViewModel.Phase.READY, original);
            MintSession previous = model.session();
            model.worker().submit(() -> previous.edit(0x1000, "comment", "Keep this work")).get(5, TimeUnit.SECONDS);
            instrumentation.runOnMainSync(() -> {
                model.rememberWorkspace(0x1000, 0x1004, Pane.C);
                model.openSavedProject(fixture, abandoned);
            });
            assertTrue("Replacement did not start", reopening.await(10, TimeUnit.SECONDS));
            instrumentation.runOnMainSync(() -> {
                assertTrue(model.isOpening());
                assertEquals(original, model.openedProjectId());
                assertSame(previous, model.session());
                model.cancel();
            });
            assertCompletion(completions, WorkspaceViewModel.Phase.CANCELED, original);
            assertEquals(original, model.openedProjectId());
            // Only a project that was opened moves to the top of the list.
            assertTrue(target.getSharedPreferences(prefix + "project-" + original, Context.MODE_PRIVATE).contains("last_opened"));
            assertFalse(target.getSharedPreferences(prefix + "project-" + abandoned, Context.MODE_PRIVATE).contains("last_opened"));
            assertSame(previous, model.session());
            assertEquals(0x1000, model.selectedAddress());
            assertEquals(0x1004, model.listingAddress());
            assertEquals(Pane.C, model.pane());

            instrumentation.runOnMainSync(() -> model.openSavedProject(fixture, replacement));
            releaseReopen.countDown();
            assertCompletion(completions, WorkspaceViewModel.Phase.READY, replacement);
            model.worker().submit(() -> {}).get(5, TimeUnit.SECONDS);
            assertTrue("An abandoned open sent a stale completion", completions.isEmpty());
            assertEquals(replacement, model.openedProjectId());
            try (MintSession reopened = raw.open(root.resolve("projects").resolve(original).resolve("input.bin").toString())) {
                reopened.attachProject(root.resolve("projects").resolve(original).resolve("program.mint").toString());
                assertEquals("Keep this work", reopened.annotation(0x1000, "comment"));
            }
        } finally {
            releaseReopen.countDown();
            instrumentation.runOnMainSync(() -> {
                model.state().removeObserver(observer);
                model.onCleared();
            });
            assertTrue(model.worker().awaitTermination(15, TimeUnit.SECONDS));
            for (String id : new String[]{original, abandoned, replacement}) target.deleteSharedPreferences(prefix + "project-" + id);
            target.deleteSharedPreferences(prefix + "projects");
            try (Stream<Path> files = Files.walk(root)) {
                for (Path path : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
            }
        }
    }

    private static void assertCompletion(LinkedBlockingQueue<WorkspaceViewModel.State> completions,
                                         WorkspaceViewModel.Phase phase, String name) throws InterruptedException {
        var result = completions.poll(15, TimeUnit.SECONDS);
        assertNotNull("Workspace did not reach " + phase, result);
        assertEquals(result.message, phase, result.phase);
        assertEquals(name, result.name);
    }
}
