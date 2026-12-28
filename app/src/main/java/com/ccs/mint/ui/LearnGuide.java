package com.ccs.mint.ui;

import android.content.SharedPreferences;
import android.graphics.Rect;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.core.view.ViewCompat;

import com.ccs.mint.R;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.progressindicator.LinearProgressIndicator;

import java.util.function.Consumer;

/** A step and its workspace button always use the same navigation target. */
final class LearnGuide {
    interface Workspace {
        void inspect(LearnLesson.Target target);
        void openPatchEditor();
        void checkPatch(Consumer<Boolean> result);
        void returnToCatalog();
    }

    private final WorkspaceActivity activity;
    private final LearnLesson lesson;
    private final LearnLesson.Text copy;
    /** The lessons name the views, and those have other names in another look. */
    private final WorkspaceLook look;
    private final Workspace workspace;
    private final SharedPreferences progress;
    private final MaterialButton guide, next;
    private AlertDialog dialog;

    LearnGuide(WorkspaceActivity activity, LearnLesson lesson, WorkspaceLook look, Workspace workspace) {
        this.activity = activity;
        this.lesson = lesson;
        this.copy = lesson.text(activity, look);
        this.look = look;
        this.workspace = workspace;
        this.progress = LearnLesson.progress(activity);
        guide = activity.findViewById(R.id.learn_guide);
        next = activity.findViewById(R.id.learn_step_next);
        updateControls(lesson.step(progress));
    }

    void setEnabled(boolean enabled) {
        guide.setEnabled(enabled);
        next.setEnabled(enabled);
    }

    private void updateControls(int step) {
        guide.setText(activity.getString(R.string.learn_guide_step, step + 1, LearnLesson.STEP_COUNT));
        guide.setContentDescription(activity.getString(R.string.learn_open_guide,
                activity.getString(R.string.lesson_step, step + 1, LearnLesson.STEP_COUNT)));
        next.setVisibility(step < LearnLesson.PRACTICE ? View.VISIBLE : View.GONE);
    }

    void show() {
        if (dialog == null || !dialog.isShowing()) showStep(lesson.step(progress));
    }

    void advance() {
        moveTo(Math.min(lesson.step(progress) + 1, LearnLesson.PRACTICE));
    }

    void dismiss() {
        if (dialog != null) dialog.dismiss();
    }

    private void moveTo(int step) {
        dismiss();
        showStep(step);
    }

    private void showStep(int step) {
        lesson.saveStep(progress, step);
        updateControls(step);
        ScrollView scroll = new ScrollView(activity);
        LinearLayout body = new LinearLayout(activity);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(24), dp(12), dp(24), dp(8));
        scroll.addView(body);

        LinearProgressIndicator bar = new LinearProgressIndicator(activity);
        bar.setMax(LearnLesson.STEP_COUNT);
        bar.setProgress(step + 1);
        body.addView(bar, layoutParams());
        TextView stepLabel = text(body);
        stepLabel.setText(activity.getString(R.string.learn_meta,
                activity.getString(R.string.lesson_step, step + 1, LearnLesson.STEP_COUNT), lesson.function));
        if (step == LearnLesson.PRACTICE) {
            practice(body, stepLabel);
        } else {
            text(body).setText(copy.explanations[step]);
            inspectButton(body, lesson.targets[step]);
            text(body).setText(R.string.lesson_continue_hint);
        }
        activity.uiSettings().applyInterface(body);
        MaterialAlertDialogBuilder builder = new MaterialAlertDialogBuilder(activity)
                .setTitle(activity.getString(R.string.learn_heading, lesson.ordinal() + 1, copy.title))
                .setView(scroll)
                .setPositiveButton(step < LearnLesson.PRACTICE ? R.string.lesson_next : android.R.string.ok,
                        (ignored, which) -> {
                            if (step < LearnLesson.PRACTICE) moveTo(step + 1);
                        });
        if (step > 0) {
            builder.setNegativeButton(R.string.lesson_previous, (ignored, which) -> moveTo(step - 1))
                    .setNeutralButton(android.R.string.cancel, null);
        } else {
            builder.setNegativeButton(android.R.string.cancel, null);
        }
        dialog = builder.create();
        dialog.setOnDismissListener(closed -> {
            if (dialog == closed) dialog = null;
        });
        dialog.show();
    }

    private void inspectButton(LinearLayout body, LearnLesson.Target target) {
        MaterialButton inspect = new MaterialButton(activity);
        body.addView(inspect, layoutParams());
        inspect.setId(R.id.learn_inspect);
        inspect.setText(target.label(activity, look));
        inspect.setOnClickListener(view -> {
            dismiss();
            workspace.inspect(target);
        });
    }

    private void practice(LinearLayout body, TextView stepLabel) {
        TextView question = text(body);
        question.setText(copy.exercise);
        question.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleMedium);
        ViewCompat.setAccessibilityHeading(question, true);
        text(body).setText(R.string.lesson_choose_answer);
        MaterialButton[] choices = new MaterialButton[copy.answers.length];
        for (int i = 0; i < copy.answers.length; ++i) {
            MaterialButton answer = choices[i] = button(body);
            answer.setText(copy.answers[i]);
            answer.setTag(i);
            answer.setId(R.id.learn_answer);
        }
        TextView quizFeedback = feedback(body);
        if (lesson.quizPassed(progress)) showAnswer(quizFeedback, true);
        for (int i = 0; i < choices.length; ++i) {
            int selected = i;
            choices[i].setOnClickListener(view -> {
                boolean correct = selected == lesson.correctAnswer;
                if (correct) lesson.saveQuizPass(progress);
                showAnswer(quizFeedback, correct);
                updateCompletion(stepLabel, body);
                revealText(quizFeedback);
            });
        }

        if (lesson.expectedPatch != null) {
            text(body).setText(copy.hint);
            MaterialButton patch = button(body);
            patch.setText(R.string.lesson_open_patch);
            patch.setOnClickListener(view -> {
                dismiss();
                workspace.openPatchEditor();
            });
            MaterialButton check = button(body);
            check.setText(R.string.lesson_check_patch);
            TextView patchFeedback = feedback(body);
            if (lesson.patchPassed(progress)) patchFeedback.setText(R.string.lesson_patch_success);
            check.setOnClickListener(view -> {
                check.setEnabled(false);
                workspace.checkPatch(result -> {
                    if (Boolean.TRUE.equals(result)) lesson.savePatchPass(progress);
                    check.setEnabled(true);
                    patchFeedback.setText(result == null ? R.string.lesson_guide_unavailable
                            : result ? R.string.lesson_patch_success : R.string.lesson_patch_missing);
                    updateCompletion(stepLabel, body);
                    revealText(patchFeedback);
                });
            });
        } else {
            MaterialButton reveal = textButton(body);
            reveal.setText(R.string.learn_tip);
            TextView hint = text(body);
            hint.setText(copy.hint);
            hint.setVisibility(View.GONE);
            reveal.setOnClickListener(view -> {
                reveal.setVisibility(View.GONE);
                hint.setVisibility(View.VISIBLE);
                revealText(hint);
            });
            if (lesson == LearnLesson.STRINGS) inspectButton(body, LearnLesson.Target.REFERENCES);
        }
        MaterialButton forward = new MaterialButton(activity);
        forward.setId(R.id.learn_following);
        body.addView(forward, layoutParams());
        MaterialButton review = textButton(body);
        review.setText(R.string.learn_revisit_steps);
        review.setOnClickListener(view -> moveTo(0));
        MaterialButton catalog = textButton(body);
        catalog.setText(R.string.lesson_back_to_catalog);
        catalog.setOnClickListener(view -> {
            dismiss();
            workspace.returnToCatalog();
        });
        updateCompletion(stepLabel, body);
    }

    private void showAnswer(TextView feedback, boolean correct) {
        int attribute = correct ? androidx.appcompat.R.attr.colorPrimary : androidx.appcompat.R.attr.colorError;
        feedback.setTextColor(MaterialColors.getColor(feedback, attribute));
        feedback.setText(activity.getString(correct ? R.string.learn_right : R.string.learn_retry,
                correct ? copy.correct : copy.wrong));
    }

    private void revealText(TextView message) {
        message.post(() -> message.requestRectangleOnScreen(
                new Rect(0, 0, message.getWidth(), message.getHeight()), activity.uiSettings().reduceMotion()));
    }

    private void updateCompletion(TextView stepLabel, LinearLayout body) {
        boolean done = lesson.isComplete(progress);
        if (done) stepLabel.setText(activity.getString(R.string.learn_done, lesson.function));
        else if (lesson.quizPassed(progress)) stepLabel.setText(R.string.learn_quiz_passed);
        MaterialButton forward = body.findViewById(R.id.learn_following);
        LearnLesson following = done ? lesson.nextIncomplete(progress) : null;
        forward.setVisibility(following == null ? View.GONE : View.VISIBLE);
        if (following != null) {
            forward.setText(activity.getString(R.string.learn_up_next, following.text(activity, look).title));
            forward.setOnClickListener(view -> {
                dismiss();
                activity.startActivity(WorkspaceActivity.learnIntent(activity, following.id));
                activity.finish();
            });
        } else if (done) stepLabel.setText(R.string.learn_all_done);
    }

    private TextView feedback(LinearLayout parent) {
        TextView result = text(parent);
        ViewCompat.setAccessibilityLiveRegion(result, ViewCompat.ACCESSIBILITY_LIVE_REGION_POLITE);
        return result;
    }

    private TextView text(LinearLayout parent) {
        TextView result = new TextView(activity);
        result.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium);
        result.setPadding(0, dp(6), 0, dp(6));
        parent.addView(result, layoutParams());
        return result;
    }

    private MaterialButton button(LinearLayout parent) {
        MaterialButton result = new MaterialButton(activity, null,
                com.google.android.material.R.attr.materialButtonOutlinedStyle);
        result.setAllCaps(false);
        parent.addView(result, layoutParams());
        return result;
    }

    private MaterialButton textButton(LinearLayout parent) {
        MaterialButton result = (MaterialButton) activity.getLayoutInflater()
                .inflate(R.layout.item_learn_action, parent, false);
        parent.addView(result);
        return result;
    }

    private LinearLayout.LayoutParams layoutParams() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }
}
