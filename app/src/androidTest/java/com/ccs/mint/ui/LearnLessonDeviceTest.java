package com.ccs.mint.ui;

import android.content.Context;
import android.content.res.Configuration;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.core.MintSession;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class LearnLessonDeviceTest {
    /** The folder Documents/Mint belongs to the user of the device. */
    @org.junit.Rule public final ProjectFolderRule projectFolder = new ProjectFolderRule();

    @Test public void everyLessonHasTwoCompleteTranslationsAndThreeDifferentChoices() {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Configuration language = new Configuration();
        language.setLocale(Locale.ENGLISH);
        Context english = context.createConfigurationContext(language);
        language.setLocale(Locale.forLanguageTag("uk"));
        Context ukrainian = context.createConfigurationContext(language);
        Set<String> ids = new HashSet<>(), assets = new HashSet<>();
        assertEquals(25, LearnLesson.values().length);
        for (LearnLesson lesson : LearnLesson.values()) {
            assertTrue(lesson.id, ids.add(lesson.id));
            assertTrue(lesson.id, assets.add(lesson.asset));
            assertSame(lesson.id, lesson, LearnLesson.find(lesson.id));
            assertEquals(lesson.id, LearnLesson.PRACTICE, lesson.targets.length);
            LearnLesson.Text en = checkText(lesson, english);
            LearnLesson.Text uk = checkText(lesson, ukrainian);
            // Catch a missing array silently falling back to English.
            assertNotEquals(lesson.id, en.title, uk.title);
            assertNotEquals(lesson.id, en.exercise, uk.exercise);
            for (int step = 0; step < lesson.targets.length; step++)
                assertNotEquals(lesson.id, en.explanations[step], uk.explanations[step]);
        }
    }

    private static LearnLesson.Text checkText(LearnLesson lesson, Context context) {
        LearnLesson.Text text = lesson.text(context, WorkspaceLook.of(context));
        for (String field : new String[]{text.title, text.summary, text.exercise, text.hint,
                text.correct, text.wrong, context.getString(lesson.chapter.title)})
            assertFalse(lesson.id, field.trim().isEmpty());
        assertEquals(lesson.id, lesson.targets.length, text.explanations.length);
        for (int i = 0; i < lesson.targets.length; i++) {
            assertFalse(lesson.id, text.explanations[i].trim().isEmpty());
            assertFalse(lesson.id, lesson.targets[i].label(context, WorkspaceLook.of(context)).trim().isEmpty());
        }
        assertEquals(lesson.id, 3, text.answers.length);
        assertTrue(lesson.id, lesson.correctAnswer >= 0 && lesson.correctAnswer < text.answers.length);
        Set<String> choices = new HashSet<>();
        for (String answer : text.answers) {
            assertFalse(lesson.id, answer.trim().isEmpty());
            assertTrue(lesson.id, choices.add(answer.trim()));
        }
        return text;
    }

    @Test public void guideTargetsMatchTheBundledBinaries() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Path temp = Files.createTempDirectory(context.getCacheDir().toPath(), "guide-fixtures-");
        try {
            for (LearnLesson lesson : LearnLesson.values()) {
                Path binary = temp.resolve(lesson.id + ".elf");
                try (InputStream asset = context.getAssets().open(lesson.asset)) {
                    Files.copy(asset, binary, StandardCopyOption.REPLACE_EXISTING);
                }
                try (MintSession session = MintSession.open(binary.toString())) {
                    session.attachProject(temp.resolve(lesson.id + ".mint").toString());
                    session.analyze();
                    checkTargets(lesson, session);
                    if (lesson.expectedPatch != null) {
                        String patch = switch (lesson) {
                            case ARITHMETIC -> "add w0, w0, #5";
                            case BRANCH -> "cmp w0, #10";
                            case RECORDS -> "sub w1, w1, w2";
                            case LOOP -> "mov w1, #5";
                            case CALLS -> "add w0, w0, #4";
                            default -> null;
                        };
                        assertNotNull(lesson.id, patch);
                        String before = session.patchReviewBytes(lesson.patchAddress, 4);
                        assertFalse(lesson.id, before.isEmpty());
                        assertNotEquals(lesson.id, lesson.expectedPatch, before);
                        assertEquals(lesson.id, lesson.expectedPatch, session.assemble(lesson.patchAddress, patch, false));
                        session.assemble(lesson.patchAddress, patch, true);
                        assertEquals(lesson.id, lesson.expectedPatch, session.patchReviewBytes(lesson.patchAddress, 4));
                        session.undoEdit(false);
                        assertEquals(lesson.id, before, session.patchReviewBytes(lesson.patchAddress, 4));
                    } else {
                        assertEquals(lesson.id, 0, lesson.patchAddress);
                        assertEquals(lesson.id, 0, session.undoDepth());
                    }
                }
            }
        } finally {
            try (Stream<Path> paths = Files.walk(temp)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private static void checkTargets(LearnLesson lesson, MintSession session) {
        long entry = lesson.entry;
        int caller = functionIndex(session, entry, lesson.function);
        String mnemonic = switch (lesson) {
            case ORIENT, REGISTERS -> "mov";
            case IMMEDIATE -> "sub";
            case ARITHMETIC, COMBINE -> "lsl";
            case SHIFT -> "lsr";
            case MASK -> "and";
            case ZERO -> "cbz";
            case BRANCH -> "b.lt";
            case UNSIGNED -> "b.hi";
            case SELECT -> "csel";
            case RANGE -> "b.lo";
            case COUNTDOWN, LOOP -> "subs";
            case SERIES -> "add";
            case BYTE -> "ldrb";
            case SIGNEDBYTE -> "ldrsb";
            case OFFSET -> "ldr";
            case FIELDS -> "ldrh";
            case RECORDS, STORE -> "str";
            case STRINGS -> "adr";
            case CALLS, HELPER, INVOICE -> "bl";
        };
        long target = checkListing(session, entry, mnemonic);
        for (LearnLesson.Target step : lesson.targets) {
            switch (step) {
                case FUNCTIONS, DISASM -> { /* Checked above for every lesson. */ }
                case C -> {
                    MintSession.DecompileView view = session.decompileResult(entry);
                    assertTrue(lesson.id + " " + view.diagnostic, view.status.isUsable());
                    assertTrue(lesson.id, view.report.contains("return"));
                }
                case IR -> {
                    String ir = session.functionIr(entry);
                    String operation = lesson == LearnLesson.BYTE ? "zext" :
                            lesson == LearnLesson.SIGNEDBYTE ? "sext" : "mul";
                    assertTrue(lesson.id, ir.contains("load") && ir.indexOf(operation) > ir.indexOf("load"));
                }
                case GRAPH -> assertTrue(lesson.id,
                        Pattern.compile("(?m)^\\d+ " + entry + " \\d+").matcher(session.cfg(entry)).find());
                case WRITES -> {
                    String writes = session.writeMap(entry);
                    if (lesson == LearnLesson.OFFSET) assertTrue(lesson.id, writes.contains("writes no memory"));
                    else assertTrue(lesson.id, Pattern.compile("\\+4\\s+4\\s").matcher(writes).find());
                }
                case TEXT -> assertTrue(lesson.id, session.strings(entry).contains("Mint practice label"));
                case REFERENCES -> assertTrue(lesson.id, session.references(LearnLesson.PRACTICE_LABEL_ADDRESS)
                        .contains(Long.toHexString(entry)));
                case CALL_GRAPH -> {
                    String name = lesson == LearnLesson.CALLS ? "score_bonus" : "count_pairs";
                    int callee = functionIndex(session, target, name);
                    assertTrue(lesson.id, Arrays.asList(session.callGraph().split("\\R"))
                            .contains(caller + " " + entry + " " + callee));
                }
                case HELPER_DISASM -> {
                    assertEquals(lesson.id, lesson.helperEntry, target);
                    boolean pairs = lesson == LearnLesson.HELPER;
                    functionIndex(session, target, pairs ? "count_pairs" : "subtotal");
                    checkListing(session, target, pairs ? "lsr" : "mul");
                }
            }
        }
    }

    private static int functionIndex(MintSession session, long entry, String name) {
        int count = session.functionCount();
        long[] addresses = new long[count];
        String[] names = new String[count];
        assertEquals(name, count, session.functions(0, count, addresses, new int[count],
                new int[count], new int[count], new int[count], names));
        int index = Arrays.asList(names).indexOf(name);
        assertTrue(name, index >= 0);
        assertEquals(name, entry, addresses[index]);
        return index;
    }

    /** Bound the evidence to this function so a following helper cannot satisfy the check. */
    private static long checkListing(MintSession session, long entry, String mnemonic) {
        long[] range = session.functionRangeAt(entry);
        assertNotNull(mnemonic, range);
        assertEquals(mnemonic, entry, range[0]);
        int count = Math.toIntExact((range[2] - entry) / 4);
        long[] addresses = new long[count], targets = new long[count];
        String[] rows = new String[count];
        int size = session.listing(entry, count, addresses, new int[count], new int[count], targets, rows, null);
        assertTrue(mnemonic, size > 0);
        assertEquals(mnemonic, entry, addresses[0]);
        for (int i = 0; i < size && addresses[i] < range[2]; i++)
            if (Arrays.asList(rows[i].trim().split("\\s+")).contains(mnemonic)) return targets[i];
        throw new AssertionError("Missing " + mnemonic + " at " + Long.toHexString(entry)
                + " in " + Arrays.toString(rows));
    }
}
