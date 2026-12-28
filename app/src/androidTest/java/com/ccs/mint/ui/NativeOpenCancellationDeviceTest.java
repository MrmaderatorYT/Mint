package com.ccs.mint.ui;

import android.os.SystemClock;
import android.util.Log;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.core.MintSession;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import java.util.zip.Adler32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.*;

/** PERF-05. All files are synthetic and private to this instrumentation run. */
@RunWith(AndroidJUnit4.class)
public final class NativeOpenCancellationDeviceTest {
    private static final String TAG = "MintNativeCancel";
    private static final int SAMPLES = 20;
    private static final long BASE = 0x1000;
    private static final int LARGE = 24 * 1024 * 1024;

    private enum Stage { OPEN_APK, ATTACH_PROJECT, DISCOVERY }

    @Test(timeout = 60_000)
    public void cancellationReleasesNativeWorkerAndAllowsRetry() throws Exception {
        var target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Path root = Files.createTempDirectory(target.getCacheDir().toPath(), "mint-native-stop-");
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            writeApk(root.resolve("sample.apk"));
            // Project identity reads the entire mapping. A sparse file keeps the Java heap small.
            try (var file = new RandomAccessFile(root.resolve("large.bin").toFile(), "rw")) {
                file.setLength(LARGE);
            }
            var code = ByteBuffer.allocate(128 * 1024).order(ByteOrder.LITTLE_ENDIAN);
            while (code.remaining() > 4) code.putInt(0xd503201f); // AArch64 NOP
            code.putInt(0xd65f03c0); // RET
            Files.write(root.resolve("code.bin"), code.array());
            String project = root.resolve("program.mint").toString();
            try (MintSession initial = raw(root, "large.bin", new AtomicBoolean())) {
                initial.attachProject(project, new AtomicBoolean());
                initial.edit(BASE, "comment", "saved before stopping");
            }
            byte[] saved = Files.readAllBytes(root.resolve("program.mint"));

            // Raw mapping is short. Check the request already pending at JNI entry separately.
            try (MintSession ignored = raw(root, "code.bin", new AtomicBoolean(true))) {
                fail("A pre-cancelled raw open returned a session");
            } catch (CancellationException expected) {
                // The same input is opened on every discovery iteration below.
            }
            for (Stage stage : Stage.values()) measure(worker, root, stage);

            assertArrayEquals(saved, Files.readAllBytes(root.resolve("program.mint")));
            worker.submit(() -> {
                try (MintSession apk = MintSession.open(root.resolve("sample.apk").toString(), new AtomicBoolean())) {
                    apk.analyze();
                    assertEquals(MintSession.AnalysisPhase.READY, apk.analysisPhase());
                }
                try (MintSession reopened = raw(root, "large.bin", new AtomicBoolean())) {
                    reopened.attachProject(project, new AtomicBoolean());
                    assertEquals("saved before stopping", reopened.annotation(BASE, "comment"));
                }
                try (MintSession fresh = raw(root, "code.bin", new AtomicBoolean())) {
                    fresh.analyze();
                    assertEquals(MintSession.AnalysisPhase.READY, fresh.analysisPhase());
                    assertTrue(fresh.functionCount() > 0);
                }
                return null;
            }).get(20, TimeUnit.SECONDS);
        } finally {
            worker.shutdown();
            assertTrue("Native worker still running", worker.awaitTermination(5, TimeUnit.SECONDS));
            try (Stream<Path> files = Files.walk(root)) {
                for (Path path : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
            }
        }
    }

    private static void measure(ExecutorService worker, Path root, Stage stage) throws Exception {
        long[] micros = new long[SAMPLES];
        for (int i = 0; i < SAMPLES; ++i) {
            Attempt attempt = new Attempt(root, stage);
            Future<Void> result = worker.submit(attempt);
            assertTrue("Worker did not enter " + stage, attempt.started.await(5, TimeUnit.SECONDS));
            long deadline = SystemClock.elapsedRealtime() + 5000;
            long requested = 0;
            do {
                Thread.sleep(2);
                requested = attempt.stopIfRunning();
            } while (requested == 0 && !result.isDone() && SystemClock.elapsedRealtime() < deadline);
            if (requested == 0) {
                attempt.stop();
                result.get(5, TimeUnit.SECONDS);
                fail("Did not observe native work in " + stage);
            }
            // Include cleanup time. The next job can start only after the session has closed.
            Future<Long> idle = worker.submit(SystemClock::elapsedRealtimeNanos);
            result.get(5, TimeUnit.SECONDS);
            micros[i] = TimeUnit.NANOSECONDS.toMicros(idle.get(5, TimeUnit.SECONDS) - requested);
        }
        String samples = Arrays.toString(micros);
        Arrays.sort(micros);
        long p95 = micros[18], max = micros[19];
        Log.i(TAG, stage + " cancel_to_idle_us=" + samples + " p95_us=" + p95 + " max_us=" + max);
        assertTrue(stage + " p95_us=" + p95, p95 <= 2_000_000);
        assertTrue(stage + " max_us=" + max, max <= 5_000_000);
    }

    private static final class Attempt implements Callable<Void> {
        final Path root;
        final Stage stage;
        final AtomicBoolean token = new AtomicBoolean();
        final CountDownLatch started = new CountDownLatch(1);
        private Thread owner;
        private MintSession analyzing;

        Attempt(Path root, Stage stage) {
            this.root = root;
            this.stage = stage;
        }

        @Override public Void call() throws Exception {
            owner = Thread.currentThread();
            try {
                if (stage == Stage.OPEN_APK) {
                    started.countDown();
                    try (MintSession ignored = MintSession.open(root.resolve("sample.apk").toString(), token)) {
                        fail("Cancelled APK returned a session");
                    }
                } else if (stage == Stage.ATTACH_PROJECT) {
                    try (MintSession session = raw(root, "large.bin", null)) {
                        started.countDown();
                        session.attachProject(root.resolve("program.mint").toString(), token);
                    }
                } else {
                    try (MintSession session = raw(root, "code.bin", token)) {
                        synchronized (this) { analyzing = session; }
                        started.countDown();
                        try { session.analyze(); }
                        finally { synchronized (this) { analyzing = null; } }
                    }
                }
                fail("Missing CancellationException for " + stage);
            } catch (CancellationException expected) {
                assertTrue("Unrequested cancellation", token.get());
            }
            return null;
        }

        // Only the worker may release its handle. The monitor guards concurrent phase and stop calls.
        synchronized long stopIfRunning() {
            if (stage == Stage.DISCOVERY) {
                if (analyzing != null && analyzing.analysisPhase() == MintSession.AnalysisPhase.DISCOVERING)
                    return stop();
            } else {
                // Observe entry into JNI. Sleeping alone could count cancellation before native work.
                String method = stage == Stage.OPEN_APK ? "nativeOpenPath" : "nativeProject";
                for (StackTraceElement frame : owner.getStackTrace()) {
                    if (frame.getClassName().equals(MintSession.class.getName()) &&
                            frame.getMethodName().equals(method) && frame.isNativeMethod()) return stop();
                }
            }
            return 0;
        }

        synchronized long stop() {
            long start = SystemClock.elapsedRealtimeNanos();
            token.set(true);
            if (analyzing != null) analyzing.cancelAnalysis();
            return start;
        }
    }

    private static MintSession raw(Path root, String file, AtomicBoolean token) throws Exception {
        return MintSession.openRaw(root.resolve(file).toString(), "aarch64", BASE, BASE, token);
    }

    private static void writeApk(Path path) throws Exception {
        // Empty DEX tables and a large compressible body, written in 64 KiB slices.
        byte[] header = new byte[112], zeros = new byte[65536];
        var dex = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        dex.put(new byte[]{'d', 'e', 'x', '\n', '0', '3', '5', 0});
        dex.putInt(32, header.length + LARGE);
        dex.putInt(36, header.length);
        dex.putInt(40, 0x12345678);
        Adler32 adler = new Adler32();
        adler.update(header, 12, header.length - 12);
        for (int at = 0; at < LARGE; at += zeros.length) adler.update(zeros);
        dex.putInt(8, (int) adler.getValue());
        try (var zip = new ZipOutputStream(Files.newOutputStream(path))) {
            zip.putNextEntry(new ZipEntry("classes.dex"));
            zip.write(header);
            for (int at = 0; at < LARGE; at += zeros.length) zip.write(zeros);
            zip.closeEntry();
        }
    }
}
