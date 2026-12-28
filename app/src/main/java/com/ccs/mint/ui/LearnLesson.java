package com.ccs.mint.ui;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.ArrayRes;
import androidx.annotation.StringRes;

import com.ccs.mint.R;

import static com.ccs.mint.ui.LearnLesson.Target.*;

/** IDs are persisted in project directories and preferences. Only display order uses ordinals. */
enum LearnLesson {
    ORIENT("orient", Chapter.BASICS, R.array.lesson_orient, "starting_lives", 0x4234, 1,
            FUNCTIONS, DISASM, C),
    REGISTERS("registers", Chapter.BASICS, R.array.lesson_registers, "bonus_total", 0x4234, 0,
            DISASM, C, DISASM),
    IMMEDIATE("immediate", Chapter.BASICS, R.array.lesson_immediate, "spare_seats", 0x4234, 2,
            DISASM, DISASM, C),
    ARITHMETIC("arithmetic", Chapter.BASICS, R.array.lesson_arithmetic, "scale_score", 0x4234, 1,
            DISASM, C, GRAPH, 0x4238, "00 14 00 11"),
    SHIFT("shift", Chapter.BASICS, R.array.lesson_shift, "full_boxes", 0x4230, 1,
            FUNCTIONS, DISASM, C),
    MASK("mask", Chapter.BASICS, R.array.lesson_mask, "blue_channel", 0x4230, 2,
            DISASM, C, DISASM),
    COMBINE("combine", Chapter.BASICS, R.array.lesson_combine, "perimeter", 0x4230, 0,
            DISASM, GRAPH, C),

    ZERO("zero", Chapter.DECISIONS, R.array.lesson_zero, "delivery_fee", 0x4230, 2,
            DISASM, GRAPH, C),
    BRANCH("branch", Chapter.DECISIONS, R.array.lesson_branch, "choose_level", 0x4234, 0,
            DISASM, C, GRAPH, 0x4234, "1f 28 00 71"),
    UNSIGNED("unsigned", Chapter.DECISIONS, R.array.lesson_unsigned, "parcel_rate", 0x4234, 0,
            DISASM, C, GRAPH),
    SELECT("select", Chapter.DECISIONS, R.array.lesson_select, "smaller_count", 0x4234, 1,
            DISASM, GRAPH, C),
    RANGE("range", Chapter.DECISIONS, R.array.lesson_range, "award_tier", 0x4230, 2,
            GRAPH, DISASM, C),

    COUNTDOWN("countdown", Chapter.LOOPS, R.array.lesson_countdown, "count_pairs", 0x4234, 1,
            DISASM, GRAPH, C),
    LOOP("loop", Chapter.LOOPS, R.array.lesson_loop, "repeat_add", 0x4230, 1,
            DISASM, C, GRAPH, 0x4234, "a1 00 80 52"),
    SERIES("series", Chapter.LOOPS, R.array.lesson_series, "sum_terms", 0x4230, 0,
            DISASM, C, GRAPH),

    BYTE("byte", Chapter.MEMORY, R.array.lesson_byte, "read_red", 0x422c, 1,
            DISASM, IR, C),
    SIGNEDBYTE("signedbyte", Chapter.MEMORY, R.array.lesson_signedbyte, "read_temperature", 0x423c, 2,
            DISASM, IR, C),
    OFFSET("offset", Chapter.MEMORY, R.array.lesson_offset, "third_sample", 0x4234, 0,
            C, DISASM, WRITES),
    FIELDS("fields", Chapter.MEMORY, R.array.lesson_fields, "tile_area", 0x4230, 2,
            DISASM, C, IR),
    RECORDS("records", Chapter.MEMORY, R.array.lesson_records, "update_pair", 0x4230, 2,
            DISASM, C, GRAPH, 0x4234, "21 00 02 4b"),
    STORE("store", Chapter.MEMORY, R.array.lesson_store, "record_visit", 0x4230, 1,
            WRITES, DISASM, C),

    STRINGS("strings", Chapter.CONNECTIONS, R.array.lesson_strings, "label_address", 0x4248, 0,
            DISASM, TEXT, REFERENCES),
    CALLS("calls", Chapter.CONNECTIONS, R.array.lesson_calls, "boost_score", 0x4230, 2,
            DISASM, C, CALL_GRAPH, 0x4238, "00 10 00 11"),
    HELPER("helper", Chapter.CONNECTIONS, R.array.lesson_helper, "shelves_needed", 0x4234, 0,
            CALL_GRAPH, DISASM, HELPER_DISASM, 0x4248),
    INVOICE("invoice", Chapter.CONNECTIONS, R.array.lesson_invoice, "invoice_total", 0x4234, 2,
            DISASM, HELPER_DISASM, GRAPH, 0x4250);

    enum Chapter {
        BASICS(R.string.learn_basics),
        DECISIONS(R.string.learn_decisions),
        LOOPS(R.string.learn_loops),
        MEMORY(R.string.learn_memory),
        CONNECTIONS(R.string.learn_connections);

        @StringRes final int title;
        Chapter(int title) { this.title = title; }
    }

    enum Target {
        FUNCTIONS(Pane.FUNCTIONS), DISASM(Pane.DISASM), C(Pane.C), IR(Pane.IR), GRAPH(Pane.GRAPH),
        WRITES(Pane.WRITES), TEXT(Pane.STRINGS), REFERENCES(Pane.XREFS),
        CALL_GRAPH(Pane.GRAPH), HELPER_DISASM(Pane.DISASM);

        final int pane;
        Target(int pane) { this.pane = pane; }

        String label(Context context, WorkspaceLook look) {
            if (this == REFERENCES) return context.getString(R.string.lesson_show_references);
            if (this == CALL_GRAPH) return context.getString(R.string.learn_show_calls);
            if (this == HELPER_DISASM) return context.getString(look.text(R.string.learn_show_helper));
            return context.getString(R.string.lesson_show_panel, context.getString(look.title(pane)));
        }
    }

    /** The same twelve fields are required in both localizations. */
    static final class Text {
        final String title, summary, exercise, hint, correct, wrong;
        final String[] explanations, answers;

        Text(String[] items) {
            if (items.length != 12) throw new IllegalArgumentException("Incomplete lesson");
            title = items[0];
            summary = items[1];
            explanations = new String[]{items[2], items[3], items[4]};
            exercise = items[5];
            hint = items[6];
            answers = new String[]{items[7], items[8], items[9]};
            correct = items[10];
            wrong = items[11];
        }
    }

    static final int PRACTICE = 3;
    static final int STEP_COUNT = PRACTICE + 1;
    static final long PRACTICE_LABEL_ADDRESS = 0x233;
    private static final String LAST = "lastLesson";

    final String id, asset, function, expectedPatch;
    final Chapter chapter;
    final long entry, patchAddress, helperEntry;
    final int correctAnswer;
    final Target[] targets;
    @ArrayRes private final int copy;

    LearnLesson(String id, Chapter chapter, int copy, String function, long entry, int answer,
                Target first, Target second, Target third) {
        this(id, chapter, copy, function, entry, answer, first, second, third, 0, null);
    }

    LearnLesson(String id, Chapter chapter, int copy, String function, long entry, int answer,
                Target first, Target second, Target third, long helperEntry) {
        this(id, chapter, copy, function, entry, answer, first, second, third, helperEntry, null);
    }

    LearnLesson(String id, Chapter chapter, @ArrayRes int copy, String function, long entry, int answer,
                Target first, Target second, Target third, long secondaryAddress, String expectedPatch) {
        this.id = id;
        this.chapter = chapter;
        this.copy = copy;
        this.function = function;
        this.asset = "learn/" + (id.equals("records") ? "memory" : id) + ".elf";
        this.entry = entry;
        this.expectedPatch = expectedPatch;
        this.patchAddress = expectedPatch == null ? 0 : secondaryAddress;
        this.helperEntry = expectedPatch == null ? secondaryAddress : 0;
        this.correctAnswer = answer;
        this.targets = new Target[]{first, second, third};
    }

    /** The lessons are written for the tabs. In another look they name the views as they are called there. */
    Text text(Context context, WorkspaceLook look) {
        String[] items = context.getResources().getStringArray(copy);
        if (look == WorkspaceLook.GHIDRA) {
            String[] tabs = context.getResources().getStringArray(R.array.lesson_view_names);
            String[] windows = context.getResources().getStringArray(R.array.ghidra_lesson_view_names);
            for (int i = 0; i < items.length; i++) items[i] = rename(items[i], tabs, windows);
        }
        return new Text(items);
    }

    /** Puts each phrase of {@code to} in the place of the one with the same number in {@code from}. */
    static String rename(String text, String[] from, String[] to) {
        if (from.length != to.length) throw new IllegalArgumentException("Unpaired view names");
        StringBuilder out = new StringBuilder();
        for (int at = 0; at < text.length(); ) {
            int found = -1;
            for (int i = 0; i < from.length && found < 0; i++) if (text.startsWith(from[i], at)) found = i;
            out.append(found < 0 ? text.substring(at, at + 1) : to[found]);
            at += found < 0 ? 1 : from[found].length();
        }
        return out.toString();
    }

    static LearnLesson find(String id) {
        for (LearnLesson lesson : values()) if (lesson.id.equals(id)) return lesson;
        return null;
    }

    static SharedPreferences progress(Context context) {
        return context.getSharedPreferences("learn_progress", Context.MODE_PRIVATE);
    }

    LearnLesson nextIncomplete(SharedPreferences progress) {
        LearnLesson[] lessons = values();
        for (int i = 1; i < lessons.length; i++) {
            LearnLesson candidate = lessons[(ordinal() + i) % lessons.length];
            if (!candidate.isComplete(progress)) return candidate;
        }
        return null;
    }

    static LearnLesson resume(SharedPreferences progress) {
        LearnLesson last = find(progress.getString(LAST, ""));
        if (last == null) last = values()[0];
        return last.isComplete(progress) ? last.nextIncomplete(progress) : last;
    }

    boolean isComplete(SharedPreferences progress) {
        return quizPassed(progress) && (expectedPatch == null || patchPassed(progress));
    }

    boolean quizPassed(SharedPreferences progress) { return progress.getBoolean(id + ".quiz", false); }
    boolean patchPassed(SharedPreferences progress) { return progress.getBoolean(id + ".patch", false); }

    void saveQuizPass(SharedPreferences progress) {
        progress.edit().putBoolean(id + ".quiz", true).apply();
    }

    void savePatchPass(SharedPreferences progress) {
        progress.edit().putBoolean(id + ".patch", true).apply();
    }

    int step(SharedPreferences progress) {
        return Math.max(0, Math.min(PRACTICE, progress.getInt(id + ".step", 0)));
    }

    void saveStep(SharedPreferences progress, int step) {
        progress.edit().putInt(id + ".step", step).putString(LAST, id).apply();
    }
}
