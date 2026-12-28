package com.ccs.mint.ui;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

public final class ProjectImportCancellationTest {
    @Rule public final TemporaryFolder folder = new TemporaryFolder();

    private enum Stall { OPEN, READ, CLOSE }

    /** Deliberately ignores interrupts. A late provider cannot own or publish project data. */
    private static final class Provider implements ProjectStore.InputSource {
        final Stall stall;
        final CountDownLatch entered = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final CountDownLatch stopped = new CountDownLatch(1);
        final CountDownLatch closed = new CountDownLatch(1);
        final AtomicInteger closes = new AtomicInteger();

        Provider(Stall stall) { this.stall = stall; }

        private void pause(Stall stage) {
            if (stage != stall) return;
            entered.countDown();
            while (release.getCount() != 0) {
                try { release.await(); } catch (InterruptedException ignored) { }
            }
        }

        @Override public void cancel() { stopped.countDown(); }

        @Override public InputStream open() {
            pause(Stall.OPEN);
            return new ByteArrayInputStream(new byte[]{'P', 'K'}) {
                @Override public int read(byte[] bytes, int offset, int count) {
                    if (available() == 0) pause(Stall.READ);
                    return super.read(bytes, offset, count);
                }

                @Override public void close() {
                    closes.incrementAndGet();
                    pause(Stall.CLOSE);
                    closed.countDown();
                }
            };
        }
    }

    @Test public void stalledOpenDoesNotBlockNextImport() throws Exception { cancel(Stall.OPEN, false); }
    @Test public void stalledReadDoesNotBlockNextImport() throws Exception { cancel(Stall.READ, false); }
    @Test public void stalledCloseDoesNotPublishInput() throws Exception { cancel(Stall.CLOSE, false); }
    @Test public void stalledArchiveReadRemovesRestoreStage() throws Exception { cancel(Stall.READ, true); }

    private void cancel(Stall stage, boolean archive) throws Exception {
        File root = folder.newFolder("projects");
        AtomicBoolean token = new AtomicBoolean();
        Provider provider = new Provider(stage);
        ExecutorService workspace = Executors.newSingleThreadExecutor();
        try {
            Future<?> first = workspace.submit(() -> {
                if (archive) {
                    try (InputStream input = new CancellableInput(provider, token)) {
                        return ProjectArchive.restore(input, root, token, null).binary;
                    }
                }
                return ProjectStore.copyInput(root, provider, token, "clone-old", "");
            });
            assertTrue("provider reached " + stage, provider.entered.await(5, TimeUnit.SECONDS));
            token.set(true);
            ExecutionException failure = assertThrows(ExecutionException.class, () -> first.get(2, TimeUnit.SECONDS));
            assertTrue(String.valueOf(failure.getCause()), failure.getCause() instanceof IOException);
            assertTrue(failure.getCause().getMessage().contains("cancelled"));
            assertTrue("cancel sent to provider", provider.stopped.await(2, TimeUnit.SECONDS));
            assertArrayEquals("no partial input, project or archive stage", new String[0], root.list());

            byte[] expected = {4, 1, 9};
            File next = workspace.submit(() -> ProjectStore.copyInput(root, () -> new ByteArrayInputStream(expected),
                    new AtomicBoolean(), "clone-new", "")).get(2, TimeUnit.SECONDS);
            assertArrayEquals(expected, Files.readAllBytes(next.toPath()));
            assertEquals("provider still blocked", 1, provider.release.getCount());
        } finally {
            provider.release.countDown();
            workspace.shutdownNow();
        }
        assertTrue("late stream closed", provider.closed.await(2, TimeUnit.SECONDS));
        assertEquals(1, provider.closes.get());
        assertArrayEquals(new String[]{"clone-new"}, root.list());
    }

    @Test public void copyKeepsAllBlocksAndPropagatesFinalProviderError() throws Exception {
        File root = folder.newFolder("projects");
        byte[] expected = new byte[65536 * 9 + 113];
        new Random(12).nextBytes(expected);
        File next = ProjectStore.copyInput(root, () -> new ByteArrayInputStream(expected),
                new AtomicBoolean(), "lesson-ok", "");
        assertArrayEquals(expected, Files.readAllBytes(next.toPath()));
        IOException error = new IOException("provider rejected close");
        assertSame(error, assertThrows(IOException.class, () -> ProjectStore.copyInput(root,
                () -> new ByteArrayInputStream(expected) {
                    @Override public void close() throws IOException { throw error; }
                }, new AtomicBoolean(), "lesson-lost", "")));
        assertArrayEquals(new String[]{"lesson-ok"}, root.list());
    }
}
