package com.ccs.mint.ui;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import android.os.Bundle;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.core.MintSession;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * In-app half of the real low-memory termination journey.
 *
 * {@code app/src/androidTest/run_low_memory_kill.py} seeds a saved project,
 * confirms a comment through the workspace UI, leaves a replacement unconfirmed
 * in the open dialog, backgrounds Mint and raises memory pressure until lmkd
 * kills the never-instrumented workspace process. An instrumented process would
 * stay at the foreground oom_score_adj, so lmkd would not pick it. After the cold
 * start the driver passes both pids here.
 *
 * The test is skipped unless the driver selects the verify phase, so a normal
 * connected run neither needs nor touches the fixture. The driver owns seeding
 * and cleanup of Mint's storage.
 */
@RunWith(AndroidJUnit4.class)
public final class LowMemoryKillDeviceTest {
    private static final long ENTRY = 0x1000L;
    private static final byte[] SOURCE = {
            (byte) 0xe0, 0, (byte) 0x80, (byte) 0xd2,
            (byte) 0xc0, 3, 0x5f, (byte) 0xd6
    };

    @Test public void verifyAfterLowMemoryKill() throws Exception {
        Bundle args = InstrumentationRegistry.getArguments();
        assumeTrue("verify".equals(args.getString("mintLowMemoryPhase")));
        assertTrue("ApplicationExitInfo needs API 30", Build.VERSION.SDK_INT >= Build.VERSION_CODES.R);
        Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        RawImportConfig raw = new RawImportConfig("aarch64", ENTRY, ENTRY);
        String token = argument(args, "mintLowMemoryToken");
        String id = argument(args, "mintLowMemoryProject");
        assertTrue(token.matches("[a-f0-9]{32}"));
        assertEquals("lmk" + token.substring(0, 12) + raw.projectSuffix(), id);
        int killedPid = Integer.parseInt(argument(args, "mintLowMemoryKilledPid"));
        int restoredPid = Integer.parseInt(argument(args, "mintLowMemoryRestoredPid"));
        String confirmed = argument(args, "mintLowMemoryConfirmed");
        String unconfirmed = argument(args, "mintLowMemoryUnconfirmed");
        int self = android.os.Process.myPid();
        assertNotEquals(killedPid, self);
        assertNotEquals(restoredPid, self);
        assertNotEquals(killedPid, restoredPid);
        assertNotEquals(confirmed, unconfirmed);

        // Android's own record decides whether this was a low-memory kill.
        ActivityManager manager = target.getSystemService(ActivityManager.class);
        ApplicationExitInfo killed = exitOf(manager, target.getPackageName(), killedPid, 0);
        assertNotNull("Android recorded no exit for the killed pid " + killedPid, killed);
        assertEquals("Exit of pid " + killedPid + ": " + killed,
                ApplicationExitInfo.REASON_LOW_MEMORY, killed.getReason());
        // This instrumentation replaced the cold-started process. Its record must not
        // read as a low-memory kill, or the check above would not discriminate.
        ApplicationExitInfo replaced = exitOf(manager, target.getPackageName(), restoredPid, 10_000);
        assertNotNull("Android recorded no exit for the restored pid " + restoredPid, replaced);
        assertNotEquals("Exit of pid " + restoredPid + ": " + replaced,
                ApplicationExitInfo.REASON_LOW_MEMORY, replaced.getReason());

        Path project = ProjectStore.findProject(target, id).getParentFile().toPath();
        Path program = project.resolve("program.mint");
        byte[] committed = Files.readAllBytes(program);
        assertFalse("Unconfirmed dialog input reached the project file",
                new String(committed, StandardCharsets.UTF_8).contains(unconfirmed));
        try (DirectoryStream<Path> leftovers = Files.newDirectoryStream(project, "program.mint*.tmp.*")) {
            assertFalse("The killed process left an unfinished save", leftovers.iterator().hasNext());
        }

        Path journal = target.getCacheDir().toPath().resolve("mint-low-memory-" + token);
        assertFalse(Files.exists(journal));
        try {
            Path oracleDirectory = Files.createDirectories(journal);
            Files.copy(project.resolve("input.bin"), oracleDirectory.resolve("input.bin"));
            Files.copy(program, oracleDirectory.resolve("program.mint"));
            try (MintSession oracle = open(raw, oracleDirectory, true);
                 MintSession recovered = open(raw, project, false)) {
                assertTrue(oracle.warnings(), oracle.warnings().contains("mode=full "));
                assertEquals(confirmed, recovered.annotation(ENTRY, "comment"));
                String recovery = recovered.recoveryText();
                assertTrue(recovery, recovery.startsWith("recovery: no unfinished save or cache write;"));
                assertTrue(recovery, recovery.contains("history is session-only"));
                try {
                    recovered.undoEdit(false);
                    fail("A cold start replayed undo history of the killed process");
                } catch (IllegalStateException expected) {
                    assertTrue(expected.getMessage(), expected.getMessage().contains("nothing to undo"));
                }
                assertEquals(confirmed, recovered.annotation(ENTRY, "comment"));
                assertTrue(recovered.decompileView(ENTRY)[0].contains("User comment: " + confirmed));
                assertEquivalent(oracle, recovered);
            }
        } finally {
            if (Files.exists(journal)) deleteTree(journal);
        }
        assertArrayEquals("Verification must not rewrite the project", committed, Files.readAllBytes(program));
        assertArrayEquals(SOURCE, Files.readAllBytes(project.resolve("input.bin")));

        Bundle status = new Bundle();
        status.putString("mintLowMemory", String.format(Locale.US,
                "verified killed=%d reason=%d restored=%d reason=%d",
                killedPid, killed.getReason(), restoredPid, replaced.getReason()));
        // 2 is the runner's in-progress code: an extra status line, not a test result.
        InstrumentationRegistry.getInstrumentation().sendStatus(2, status);
    }

    private static String argument(Bundle args, String name) {
        String value = args.getString(name);
        assertNotNull("Missing instrumentation argument " + name, value);
        return value;
    }

    private static ApplicationExitInfo exitOf(ActivityManager manager, String packageName, int pid,
                                              long waitMillis) throws InterruptedException {
        long deadline = System.nanoTime() + waitMillis * 1_000_000L;
        do {
            List<ApplicationExitInfo> exits = manager.getHistoricalProcessExitReasons(packageName, pid, 0);
            for (ApplicationExitInfo exit : exits) {
                if (exit.getPid() == pid) return exit;
            }
            if (waitMillis > 0) Thread.sleep(100);
        } while (System.nanoTime() < deadline);
        return null;
    }

    private static MintSession open(RawImportConfig raw, Path directory, boolean full) throws Exception {
        MintSession session = raw.open(directory.resolve("input.bin").toString());
        try {
            session.attachProject(directory.resolve("program.mint").toString());
            if (full) session.reanalyze();
            else session.analyze();
            return session;
        } catch (Exception | Error failure) {
            session.close();
            throw failure;
        }
    }

    private static void assertEquivalent(MintSession oracle, MintSession candidate) {
        assertEquals(oracle.annotation(ENTRY, "name"), candidate.annotation(ENTRY, "name"));
        assertEquals(oracle.annotation(ENTRY, "comment"), candidate.annotation(ENTRY, "comment"));
        assertEquals(oracle.functionCount(), candidate.functionCount());
        assertArrayEquals(oracle.functionRangeAt(ENTRY), candidate.functionRangeAt(ENTRY));
        assertEquals(oracle.cfg(ENTRY), candidate.cfg(ENTRY));
        assertEquals(oracle.functionIr(ENTRY), candidate.functionIr(ENTRY));
        assertArrayEquals(oracle.decompileView(ENTRY), candidate.decompileView(ENTRY));
        assertEquals(oracle.xrefs(ENTRY), candidate.xrefs(ENTRY));
        assertEquals(oracle.typesCHeader(), candidate.typesCHeader());
    }

    private static void deleteTree(Path root) throws Exception {
        try (Stream<Path> files = Files.walk(root)) {
            for (Path path : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
        }
    }
}
