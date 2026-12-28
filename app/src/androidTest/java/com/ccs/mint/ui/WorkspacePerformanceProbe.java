package com.ccs.mint.ui;

import android.app.Instrumentation;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Debug;
import android.os.SystemClock;

import androidx.lifecycle.Observer;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.core.MintSession;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/** Opt-in measurement of the production ViewModel and Program path on Android. */
@RunWith(AndroidJUnit4.class)
public final class WorkspacePerformanceProbe {
    /** The folder Documents/Mint belongs to the user of the device. */
    @org.junit.Rule public final ProjectFolderRule projectFolder = new ProjectFolderRule();

    private static final int TIMEOUT_SECONDS = 180;
    private static final int PSS_INTERVAL_MS = 25;

    private final Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();

    @Test public void probe() throws Exception {
        Bundle arguments = InstrumentationRegistry.getArguments();
        String run = arguments.getString("mint_perf_run");
        assumeTrue("Opt in through tools/mint_android_performance.py", run != null);
        assertTrue("Invalid test-owned cache directory", run.matches("mint-perf-[0-9a-f]{32}"));
        Context target = instrumentation.getTargetContext();
        assertEquals("Use the disposable benchmark application ID", "com.ccs.mint.prod006test", target.getPackageName());
        File cache = target.getCacheDir().getCanonicalFile();
        File runDirectory = new File(cache, run).getCanonicalFile();
        assertEquals(cache, runDirectory.getParentFile());
        assertEquals(run, runDirectory.getName());
        File source = new File(runDirectory, "fixture.elf").getCanonicalFile();
        assertTrue("Missing staged test fixture", source.isFile());
        assertEquals(runDirectory, source.getParentFile());

        JSONObject result = new JSONObject();
        result.put("schema", 1);
        result.put("device", Build.MODEL);
        result.put("android_sdk", Build.VERSION.SDK_INT);
        result.put("android_fingerprint", Build.FINGERPRINT);
        result.put("android_abi", Build.SUPPORTED_ABIS[0]);
        result.put("package", target.getPackageName());
        result.put("fixture_bytes", source.length());
        result.put("pss_sample_interval_ms", PSS_INTERVAL_MS);
        String mode = arguments.getString("mint_perf_mode");
        result.put("mode", mode);
        try (ProbeContext fixture = new ProbeContext(target, runDirectory, run)) {
            Uri uri = Uri.fromFile(source);
            if ("measure".equals(mode)) {
                long address = Long.parseUnsignedLong(arguments.getString("mint_perf_entry"), 16);
                result.put("decompile_entry", Long.toUnsignedString(address, 16));
                String id;
                JSONObject cold;
                try (Workspace workspace = new Workspace()) {
                    cold = measureOpen(workspace, () -> workspace.model.open(fixture, uri, null), address);
                    id = workspace.model.openedProjectId();
                    assertNotNull(id);
                }
                assertEquals("Cold import must run full analysis", "full", cold.getString("analysis_mode"));
                result.put("cold", cold);
                try (Workspace workspace = new Workspace()) {
                    JSONObject warm = measureOpen(workspace,
                            () -> workspace.model.openSavedProject(fixture, id), address);
                    for (String field : new String[]{"functions", "instructions", "decompile_status", "pseudo_c_sha256"}) {
                        assertEquals("Fresh analysis and Program reopen differ in " + field, cold.get(field), warm.get(field));
                    }
                    result.put("warm", warm);
                }
            } else if ("native".equals(mode)) {
                result.put("native", measureNativePhases(fixture, source));
            } else if ("texts".equals(mode)) {
                result.put("texts", measureTexts(fixture, uri, arguments.getString("mint_perf_entries").split(",")));
            } else {
                assertEquals("Unknown benchmark mode", "cancel", mode);
                int progress = Integer.parseInt(arguments.getString("mint_perf_cancel_progress"));
                assertTrue(progress >= 10 && progress < 100);
                result.put("cancel", measureCancel(fixture, uri, progress));
            }
        }
        MessageDigest fixtureDigest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = Files.newInputStream(source.toPath())) {
            byte[] buffer = new byte[65536];
            for (int size; (size = input.read(buffer)) != -1; ) fixtureDigest.update(buffer, 0, size);
        }
        result.put("fixture_sha256", digestHex(fixtureDigest.digest()));
        Bundle status = new Bundle();
        status.putString("mintPerf", result.toString());
        instrumentation.sendStatus(0, status);
    }

    /** Independent phase probe on a fresh Program, outside the ViewModel timing sample. */
    private static JSONObject measureNativePhases(Context fixture, File source) throws Exception {
        JSONObject result = new JSONObject();
        File program = new File(fixture.getFilesDir(), "program.mint");
        try (PssSampler memory = new PssSampler()) {
            long started = SystemClock.elapsedRealtimeNanos();
            try (MintSession session = MintSession.open(source.getAbsolutePath())) {
                long opened = SystemClock.elapsedRealtimeNanos();
                session.attachProject(program.getAbsolutePath());
                long attached = SystemClock.elapsedRealtimeNanos();
                session.analyze();
                long analyzed = SystemClock.elapsedRealtimeNanos();
                result.put("open_native_ns", opened - started);
                result.put("attach_program_ns", attached - opened);
                result.put("analyze_ns", analyzed - attached);
                memory.record(result);
                recordAnalysis(session, result);
                assertEquals("Standalone native probe must run full analysis", "full", result.getString("analysis_mode"));
            }
        }
        return result;
    }

    /** One text after the other, as somebody opens the functions, and the first one again after a comment. */
    private JSONObject measureTexts(Context fixture, Uri uri, String[] entries) throws Exception {
        JSONObject result = new JSONObject();
        try (Workspace workspace = new Workspace(); PssSampler memory = new PssSampler()) {
            instrumentation.runOnMainSync(() -> workspace.model.open(fixture, uri, null));
            WorkspaceViewModel.State state = workspace.awaitTerminal();
            assertEquals(state.message, WorkspaceViewModel.Phase.READY, state.phase);
            JSONArray times = new JSONArray();
            int usable = 0;
            for (String entry : entries) if (measureText(workspace, Long.parseUnsignedLong(entry, 16), times)) usable++;
            long first = Long.parseUnsignedLong(entries[0], 16);
            workspace.model.worker().submit(() -> workspace.model.session().edit(first, "comment", "measured"))
                    .get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            JSONArray again = new JSONArray();
            measureText(workspace, first, again);
            result.put("decompile_ns", times);
            result.put("usable", usable);
            result.put("after_comment_ns", again.getLong(0));
            memory.record(result);
        }
        return result;
    }

    private static boolean measureText(Workspace workspace, long address, JSONArray times) throws Exception {
        long started = SystemClock.elapsedRealtimeNanos();
        MintSession.DecompileView view = workspace.model.worker().submit(
                () -> workspace.model.session().decompileResult(address)).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        times.put(SystemClock.elapsedRealtimeNanos() - started);
        return view.status.isUsable();
    }

    private JSONObject measureOpen(Workspace workspace, Runnable open, long address) throws Exception {
        JSONObject result = new JSONObject();
        try (PssSampler memory = new PssSampler()) {
            long started = SystemClock.elapsedRealtimeNanos();
            instrumentation.runOnMainSync(open);
            WorkspaceViewModel.State state = workspace.awaitTerminal();
            result.put("open_ready_ns", workspace.terminalTime.get() - started);
            assertEquals(state.message, WorkspaceViewModel.Phase.READY, state.phase);

            long decompileStarted = SystemClock.elapsedRealtimeNanos();
            MintSession.DecompileView view = workspace.model.worker().submit(
                    () -> workspace.model.session().decompileResult(address)).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            result.put("first_decompile_ns", SystemClock.elapsedRealtimeNanos() - decompileStarted);
            memory.record(result);
            assertTrue("No usable Pseudo-C at 0x" + Long.toUnsignedString(address, 16)
                    + ": " + view.status + " " + view.diagnostic, view.status.isUsable() && !view.report.isEmpty());
            result.put("decompile_status", view.status.name());
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(view.report.getBytes(StandardCharsets.UTF_8));
            result.put("pseudo_c_sha256", digestHex(digest));
            workspace.model.worker().submit(() -> {
                recordAnalysis(workspace.model.session(), result);
                return null;
            }).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        }
        return result;
    }

    private static void recordAnalysis(MintSession session, JSONObject result) throws Exception {
        long[] stats = new long[MintSession.STAT_COUNT];
        session.stats(stats);
        result.put("functions", stats[MintSession.STAT_FUNCTIONS]);
        result.put("instructions", stats[MintSession.STAT_INSTRUCTIONS]);
        for (String line : session.warnings().split("\n")) {
            if (line.startsWith("program: mode=")) {
                String status = line.substring("program: ".length());
                result.put("analysis_mode", status.split("[ =]", 3)[1]);
                result.put("analysis_status", status);
            } else if (line.startsWith("cache not used:") || line.startsWith("derived cache could not be saved:")) {
                result.put("cache_diagnostic", line);
            }
        }
        assertTrue("Missing native analysis mode", result.has("analysis_mode"));
    }

    private JSONObject measureCancel(Context fixture, Uri uri, int threshold) throws Exception {
        try (Workspace workspace = new Workspace(); PssSampler memory = new PssSampler()) {
            long openingAt = SystemClock.elapsedRealtimeNanos();
            long deadline = openingAt + TimeUnit.SECONDS.toNanos(TIMEOUT_SECONDS);
            instrumentation.runOnMainSync(() -> workspace.model.open(fixture, uri, null));
            AtomicLong requestedAt = new AtomicLong();
            AtomicInteger progressAtRequest = new AtomicInteger();
            while (SystemClock.elapsedRealtimeNanos() < deadline && workspace.terminal.get() == null) {
                int progress = workspace.model.progress();
                if (progress >= threshold && progress < 100) {
                    instrumentation.runOnMainSync(() -> {
                        int current = workspace.model.progress();
                        if (workspace.model.isOpening() && current >= threshold && current < 100) {
                            progressAtRequest.set(current);
                            requestedAt.set(SystemClock.elapsedRealtimeNanos());
                            workspace.model.cancel();
                        }
                    });
                    if (requestedAt.get() != 0) break;
                }
                SystemClock.sleep(2);
            }
            assertTrue("Open never had a cancellable observation at progress >= " + threshold,
                    requestedAt.get() != 0);
            // Some implementations publish CANCELED before the native work exits.
            // The first runnable behind open records when the real worker is available again.
            long idleAt = workspace.model.worker().submit(SystemClock::elapsedRealtimeNanos)
                    .get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
            WorkspaceViewModel.State state = workspace.awaitTerminal();
            assertEquals(state.message, WorkspaceViewModel.Phase.CANCELED, state.phase);
            assertNull("Canceled open must not publish a session", workspace.model.session());
            JSONObject result = new JSONObject();
            result.put("requested_progress", progressAtRequest.get());
            result.put("open_to_cancel_request_ns", requestedAt.get() - openingAt);
            result.put("cancel_to_ui_state_ns", workspace.terminalTime.get() - requestedAt.get());
            result.put("cancel_to_worker_idle_ns", idleAt - requestedAt.get());
            memory.record(result);
            return result;
        }
    }

    private static String digestHex(byte[] hash) {
        StringBuilder hex = new StringBuilder();
        for (byte valueByte : hash) hex.append(Character.forDigit((valueByte & 255) >>> 4, 16))
                .append(Character.forDigit(valueByte & 15, 16));
        return hex.toString();
    }

    private final class Workspace implements AutoCloseable {
        final WorkspaceViewModel model = new WorkspaceViewModel();
        final AtomicReference<WorkspaceViewModel.State> terminal = new AtomicReference<>();
        final AtomicLong terminalTime = new AtomicLong();
        private final CountDownLatch done = new CountDownLatch(1);
        private final Observer<WorkspaceViewModel.State> observer = state -> {
            switch (state.phase) {
                case READY, FAILED, CANCELED -> {
                    if (terminal.compareAndSet(null, state)) {
                        terminalTime.set(SystemClock.elapsedRealtimeNanos());
                        done.countDown();
                    }
                }
                default -> { }
            }
        };

        Workspace() {
            instrumentation.runOnMainSync(() -> model.state().observeForever(observer));
        }

        WorkspaceViewModel.State awaitTerminal() throws InterruptedException {
            assertTrue("Opening the benchmark workspace timed out", done.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            return terminal.get();
        }

        @Override public void close() throws InterruptedException {
            instrumentation.runOnMainSync(() -> {
                model.state().removeObserver(observer);
                model.onCleared();
            });
            assertTrue("Benchmark worker did not terminate", model.worker().awaitTermination(
                    TIMEOUT_SECONDS, TimeUnit.SECONDS));
        }
    }

    private static final class ProbeContext extends ContextWrapper implements AutoCloseable {
        private final Set<String> prefs = new HashSet<>();
        private final File files;
        private final String prefix;

        ProbeContext(Context base, File directory, String prefix) throws Exception {
            super(base);
            files = Files.createDirectory(new File(directory, "workspace").toPath()).toFile();
            this.prefix = prefix + "-";
        }

        @Override public Context getApplicationContext() { return this; }
        @Override public File getFilesDir() { return files; }

        @Override public SharedPreferences getSharedPreferences(String name, int mode) {
            String privateName = prefix + name;
            synchronized (prefs) { prefs.add(privateName); }
            return super.getSharedPreferences(privateName, mode);
        }

        @Override public void close() {
            synchronized (prefs) {
                for (String name : prefs) deleteSharedPreferences(name);
            }
        }
    }

    private static final class PssSampler implements AutoCloseable {
        private final Debug.MemoryInfo sampler = new Debug.MemoryInfo();
        private final Thread thread;
        private final int startingPss;
        private int peakPss;
        private int samples;

        PssSampler() {
            startingPss = sample();
            thread = new Thread(() -> {
                try {
                    while (!Thread.currentThread().isInterrupted()) {
                        Thread.sleep(PSS_INTERVAL_MS);
                        sample();
                    }
                } catch (InterruptedException done) {
                    Thread.currentThread().interrupt();
                }
            }, "mint-perf-pss");
            thread.start();
        }

        private synchronized int sample() {
            Debug.getMemoryInfo(sampler);
            int pss = sampler.getTotalPss();
            samples++;
            peakPss = Math.max(peakPss, pss);
            return pss;
        }

        synchronized void record(JSONObject result) throws Exception {
            sample();
            result.put("starting_pss_kib", startingPss);
            result.put("peak_sampled_pss_kib", peakPss);
            result.put("pss_samples", samples);
        }

        @Override public void close() throws InterruptedException {
            thread.interrupt();
            thread.join();
        }
    }
}
