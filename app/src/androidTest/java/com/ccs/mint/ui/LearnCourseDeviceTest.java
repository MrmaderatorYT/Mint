package com.ccs.mint.ui;

import android.content.Context;
import android.content.SharedPreferences;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.google.android.material.tabs.TabLayout;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.Map;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static androidx.test.espresso.matcher.ViewMatchers.withTagValue;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class LearnCourseDeviceTest {
    /** The folder Documents/Mint belongs to the user of the device. */
    @org.junit.Rule public final ProjectFolderRule projectFolder = new ProjectFolderRule();

    private final Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
    private final SharedPreferences progress = LearnLesson.progress(context);
    private final SharedPreferences app = context.getSharedPreferences("mint", Context.MODE_PRIVATE);
    private Map<String, ?> previous;
    private String notice;

    @Before public void prepare() throws Exception {
        previous = progress.getAll();
        notice = app.getString("beta_notice_seen", null);
        String version = context.getPackageManager().getPackageInfo(context.getPackageName(), 0).versionName;
        app.edit().putString("beta_notice_seen", version).apply();
        progress.edit().clear().apply();
    }

    @After public void restore() {
        SharedPreferences.Editor restore = progress.edit().clear();
        previous.forEach((key, value) -> {
            if (value instanceof Integer) restore.putInt(key, (Integer) value);
            if (value instanceof Boolean) restore.putBoolean(key, (Boolean) value);
            if (value instanceof String) restore.putString(key, (String) value);
        });
        restore.commit();
        app.edit().putString("beta_notice_seen", notice).commit();
    }

    @Test public void allChaptersAreReachableAndSearchUsesCodeAsWellAsTitles() {
        try (ActivityScenario<WelcomeActivity> scenario = ActivityScenario.launch(
                WelcomeActivity.learnCatalogIntent(context))) {
            scenario.onActivity(activity -> {
                LinearLayout rows = activity.findViewById(R.id.learn_examples);
                assertEquals(5, rows.getChildCount());
                int total = 0;
                for (int i = 0; i < LearnLesson.Chapter.values().length; i++) {
                    assertTrue(rows.getChildAt(i).performClick());
                    int count = rows.getChildCount() - LearnLesson.Chapter.values().length;
                    assertTrue(count > 0);
                    for (int child = 1; child <= count; ++child) {
                        TextView title = rows.getChildAt(i + child).findViewById(R.id.learn_example_title);
                        assertTrue(title.getText().toString().endsWith(LearnLesson.values()[total++].text(activity, WorkspaceLook.of(activity)).title));
                    }
                    assertTrue(rows.getChildAt(i).performClick());
                }
                assertEquals(25, total);
                EditText search = activity.findViewById(R.id.learn_search);
                search.setText(" NO_SUCH_LESSON ");
                assertEquals(activity.getString(R.string.learn_none), ((TextView) rows.getChildAt(0)).getText().toString());
                search.setText("CSEL");
                assertEquals(1, rows.getChildCount());
                search.setText("invoice_total");
            });
            scenario.recreate();
            scenario.onActivity(activity -> {
                LinearLayout rows = activity.findViewById(R.id.learn_examples);
                assertEquals(1, rows.getChildCount());
                TextView result = rows.findViewById(R.id.learn_example_title);
                assertTrue(result.getText().toString().endsWith(LearnLesson.INVOICE.text(activity, WorkspaceLook.of(activity)).title));
            });
        }
    }

    @Test public void oldProgressAndTheLastUnfinishedStepSurviveCourseExpansion() {
        progress.edit().putBoolean("arithmetic.quiz", true).putBoolean("arithmetic.patch", true)
                .putBoolean("strings.quiz", true).putInt("loop.step", 2).apply();
        assertTrue(LearnLesson.ARITHMETIC.isComplete(progress));
        assertTrue(LearnLesson.STRINGS.isComplete(progress));
        assertEquals(2, LearnLesson.LOOP.step(progress));
        assertFalse(LearnLesson.LOOP.isComplete(progress));
        LearnLesson.INVOICE.saveStep(progress, 2);
        assertSame(LearnLesson.INVOICE, LearnLesson.resume(progress));
        LearnLesson.INVOICE.saveQuizPass(progress);
        assertSame(LearnLesson.ORIENT, LearnLesson.resume(progress));
        for (LearnLesson lesson : LearnLesson.values()) {
            lesson.saveQuizPass(progress);
            if (lesson.expectedPatch != null) lesson.savePatchPass(progress);
        }
        assertNull(LearnLesson.resume(progress));
    }

    @Test public void firstLessonOpensRealPanesAndRequiresTheRightAnswer() throws Exception {
        LearnLesson lesson = LearnLesson.ORIENT;
        try (ActivityScenario<WorkspaceActivity> scenario = ActivityScenario.launch(
                WorkspaceActivity.learnIntent(context, lesson.id))) {
            for (int i = 0; i < LearnLesson.PRACTICE; i++) {
                int step = i;
                waitForGuide(scenario);
                onView(withId(R.id.learn_inspect)).inRoot(isDialog()).check((view, error) -> {
                    if (error != null) throw error;
                    assertEquals(lesson.targets[step].label(view.getContext(), WorkspaceLook.of(view.getContext())), ((TextView) view).getText().toString());
                    assertTrue(view.performClick());
                });
                waitForGuide(scenario);
                scenario.onActivity(activity -> {
                    TabLayout tabs = activity.findViewById(R.id.nav);
                    assertEquals(lesson.targets[step].pane, tabs.getSelectedTabPosition());
                    assertTrue(activity.findViewById(R.id.learn_step_next).performClick());
                });
            }
            assertEquals(LearnLesson.PRACTICE, lesson.step(progress));
            answer(0);
            assertFalse(lesson.isComplete(progress));
            answer(1);
            assertTrue(lesson.isComplete(progress));
            assertSame(LearnLesson.REGISTERS, LearnLesson.resume(progress));
            onView(withId(R.id.learn_following)).inRoot(isDialog()).check((view, error) -> {
                if (error != null) throw error;
                assertTrue(view.isShown());
            });
        }
    }

    private static void waitForGuide(ActivityScenario<WorkspaceActivity> scenario) throws InterruptedException {
        long until = android.os.SystemClock.elapsedRealtime() + 10000;
        boolean[] ready = {false};
        do {
            scenario.onActivity(activity -> {
                View guide = activity.findViewById(R.id.learn_guide);
                ready[0] = guide.isShown() && guide.isEnabled();
            });
            if (ready[0]) return;
            Thread.sleep(30);
        } while (android.os.SystemClock.elapsedRealtime() < until);
        fail("Lesson guide did not become available");
    }

    private static void answer(int index) {
        onView(allOf(withId(R.id.learn_answer), withTagValue(is((Object) index))))
                .inRoot(isDialog()).check((view, error) -> {
                    if (error != null) throw error;
                    assertTrue(view.performClick());
                });
    }
}
