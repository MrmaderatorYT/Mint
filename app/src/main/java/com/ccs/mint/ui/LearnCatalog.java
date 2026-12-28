package com.ccs.mint.ui;

import android.content.SharedPreferences;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.core.view.ViewCompat;

import com.ccs.mint.R;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.progressindicator.LinearProgressIndicator;

import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;

/** Keep the start page cheap. Load lesson text and create cards only when Learn is open. */
final class LearnCatalog {
    private final WelcomeActivity activity;
    private final SharedPreferences progress;
    private final LinearLayout rows;
    private final EditText search;
    private final Map<LearnLesson, LearnLesson.Text> content = new EnumMap<>(LearnLesson.class);
    private final Map<LearnLesson, String> index = new EnumMap<>(LearnLesson.class);
    private final LearnLesson[] lessons = LearnLesson.values();
    private int expanded;

    LearnCatalog(WelcomeActivity activity, Bundle state) {
        this.activity = activity;
        progress = LearnLesson.progress(activity);
        rows = activity.findViewById(R.id.learn_examples);
        expanded = state == null ? -1 : state.getInt("learnChapter", -1);
        search = activity.findViewById(R.id.learn_search);
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable text) {
                if (!content.isEmpty()) showMatches();
            }
        });
    }

    void save(Bundle state) { state.putInt("learnChapter", expanded); }

    void refresh() {
        if (content.isEmpty()) {
            for (LearnLesson lesson : lessons) {
                LearnLesson.Text text = lesson.text(activity, WorkspaceLook.of(activity));
                content.put(lesson, text);
                String fields = activity.getString(lesson.chapter.title) + " " + lesson.function + " " +
                        text.title + " " + text.summary + " " + String.join(" ", text.explanations);
                index.put(lesson, fields.toLowerCase(Locale.ROOT));
            }
        }
        int done = 0;
        for (LearnLesson lesson : lessons) if (lesson.isComplete(progress)) done++;
        TextView total = activity.findViewById(R.id.learn_catalog_progress);
        total.setText(activity.getString(R.string.lesson_catalog_progress, done, lessons.length));
        LinearProgressIndicator bar = activity.findViewById(R.id.learn_progress_bar);
        bar.setMax(lessons.length);
        bar.setProgress(done);
        LearnLesson next = LearnLesson.resume(progress);
        MaterialButton resume = activity.findViewById(R.id.learn_resume);
        resume.setVisibility(next == null ? View.GONE : View.VISIBLE);
        if (next == null) total.setText(R.string.learn_all_done);
        else {
            resume.setText(activity.getString(done == 0 && next.step(progress) == 0
                    ? R.string.learn_start : R.string.learn_resume, content.get(next).title));
            resume.setOnClickListener(view -> open(next));
        }
        showMatches();
    }

    private void open(LearnLesson lesson) {
        activity.startActivity(WorkspaceActivity.learnIntent(activity, lesson.id));
    }

    private void showMatches() {
        String query = search.getText().toString().trim().toLowerCase(Locale.ROOT);
        rows.removeAllViews();
        if (query.isEmpty()) {
            for (LearnLesson.Chapter chapter : LearnLesson.Chapter.values()) {
                addChapter(chapter);
                if (expanded == chapter.ordinal())
                    for (LearnLesson lesson : lessons) if (lesson.chapter == chapter) addLesson(lesson);
            }
        } else {
            for (LearnLesson lesson : lessons) if (index.get(lesson).contains(query)) addLesson(lesson);
            if (rows.getChildCount() == 0) {
                TextView empty = new TextView(activity);
                empty.setText(R.string.learn_none);
                rows.addView(empty);
            }
        }
        activity.uiSettings().applyInterface(rows);
    }

    private void addChapter(LearnLesson.Chapter chapter) {
        int count = 0, done = 0;
        for (LearnLesson lesson : lessons) {
            if (lesson.chapter != chapter) continue;
            count++;
            if (lesson.isComplete(progress)) done++;
        }
        boolean showing = expanded == chapter.ordinal();
        View header = activity.getLayoutInflater().inflate(R.layout.item_learn_chapter, rows, false);
        String title = activity.getString(R.string.learn_heading, chapter.ordinal() + 1, activity.getString(chapter.title));
        String status = activity.getString(R.string.learn_counts, done, count);
        ((TextView) header.findViewById(R.id.learn_chapter_title)).setText(title);
        ((TextView) header.findViewById(R.id.learn_chapter_progress)).setText(status);
        header.findViewById(R.id.learn_chapter_arrow).setRotation(showing ? 90 : -90);
        ViewCompat.setAccessibilityHeading(header, true);
        header.setContentDescription(activity.getString(R.string.learn_meta, title, status));
        ViewCompat.setStateDescription(header, activity.getString(showing ? R.string.help_expanded : R.string.help_collapsed));
        header.setOnClickListener(view -> {
            expanded = showing ? -1 : chapter.ordinal();
            showMatches();
            // The previous chapter may have occupied several screens above this one.
            if (!showing) rows.post(() -> {
                if (expanded != chapter.ordinal()) return;
                View row = rows.getChildAt(expanded);
                if (row != null) row.requestRectangleOnScreen(new android.graphics.Rect(
                        0, 0, row.getWidth(), row.getHeight() * 3), true);
            });
        });
        rows.addView(header);
    }

    private void addLesson(LearnLesson lesson) {
        LearnLesson.Text text = content.get(lesson);
        View card = activity.getLayoutInflater().inflate(R.layout.item_learn_example, rows, false);
        ((TextView) card.findViewById(R.id.learn_example_title)).setText(
                activity.getString(R.string.learn_heading, lesson.ordinal() + 1, text.title));
        ((TextView) card.findViewById(R.id.learn_example_info)).setText(text.summary);
        String kind = activity.getString(lesson.expectedPatch == null ? R.string.learn_read : R.string.learn_patch);
        ((TextView) card.findViewById(R.id.learn_example_meta)).setText(
                activity.getString(R.string.learn_meta, kind, lesson.function));
        TextView status = card.findViewById(R.id.learn_example_status);
        boolean done = lesson.isComplete(progress);
        int step = lesson.step(progress);
        if (done || step > 0) {
            status.setVisibility(View.VISIBLE);
            status.setText(done ? activity.getString(R.string.lesson_completed)
                    : activity.getString(R.string.lesson_step, step + 1, LearnLesson.STEP_COUNT));
        }
        MaterialButton open = card.findViewById(R.id.learn_example_open);
        open.setText(done ? R.string.learn_revisit : step > 0 ? R.string.learn_continue : R.string.learn_open);
        open.setContentDescription(activity.getString(R.string.learn_open_example, text.title));
        open.setOnClickListener(view -> open(lesson));
        rows.addView(card);
    }
}
