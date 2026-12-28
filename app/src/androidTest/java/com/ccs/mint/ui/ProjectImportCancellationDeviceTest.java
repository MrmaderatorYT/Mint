package com.ccs.mint.ui;

import android.content.Context;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.*;

/** A provider pipe that never yields a byte. Keep the writer open until the
 * serial worker has taken the next task, including cleanup of the cancelled copy. */
@RunWith(AndroidJUnit4.class)
public final class ProjectImportCancellationDeviceTest {
    /** The folder Documents/Mint belongs to the user of the device. */
    @org.junit.Rule public final ProjectFolderRule projectFolder = new ProjectFolderRule();

    @Test public void stalledPipeReturnsWorkspaceToIdle() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        File root = Files.createTempDirectory(context.getCacheDir().toPath(), "mint-cancel-").toFile();
        ExecutorService workspace = Executors.newSingleThreadExecutor();
        try {
            long[] samples = new long[20];
            for (int i = 0; i < samples.length; ++i) samples[i] = cancelPipe(root, workspace);
            Log.i("MintImportCancel", "cancel to idle (us) " + Arrays.toString(samples));
            Arrays.sort(samples);
            assertTrue("p95 exceeded 2s", samples[18] <= 2_000_000);
            assertTrue("max exceeded 5s", samples[19] <= 5_000_000);
        } finally {
            workspace.shutdownNow();
            Files.delete(root.toPath());
        }
    }

    private static long cancelPipe(File root, ExecutorService workspace) throws Exception {
        AtomicBoolean cancel = new AtomicBoolean();
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch closed = new CountDownLatch(1);
        ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
        long micros;
        try (ParcelFileDescriptor writer = pipe[1]) {
            InputStream input = new FilterInputStream(new ParcelFileDescriptor.AutoCloseInputStream(pipe[0])) {
                @Override public int read(byte[] bytes, int offset, int count) throws IOException {
                    reading.countDown();
                    return super.read(bytes, offset, count);
                }
                @Override public void close() throws IOException {
                    try { super.close(); } finally { closed.countDown(); }
                }
            };
            Future<File> copy = workspace.submit(() -> ProjectStore.copyInput(root, () -> input, cancel, null, ""));
            assertTrue("read did not start", reading.await(5, TimeUnit.SECONDS));
            Future<Long> idle = workspace.submit(System::nanoTime);
            Thread.sleep(10);
            assertFalse("provider had no data", copy.isDone());
            long start = System.nanoTime();
            cancel.set(true);
            micros = TimeUnit.NANOSECONDS.toMicros(idle.get(6, TimeUnit.SECONDS) - start);
            try {
                copy.get();
                fail("the cancelled copy was published");
            } catch (ExecutionException expected) {
                assertTrue(String.valueOf(expected), expected.getCause() instanceof IOException);
                assertTrue(expected.getCause().getMessage().contains("cancelled"));
            }
            assertArrayEquals("no partial project", new String[0], root.list());
        } finally {
            cancel.set(true);
        }
        assertTrue("owned read end was not closed", closed.await(2, TimeUnit.SECONDS));
        return micros;
    }
}
