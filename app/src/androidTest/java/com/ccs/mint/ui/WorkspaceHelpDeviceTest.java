package com.ccs.mint.ui;

import android.content.Context;
import android.content.res.Resources;
import android.view.View;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.concurrent.atomic.AtomicReference;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.scrollTo;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.ViewMatchers.Visibility.GONE;
import static androidx.test.espresso.matcher.ViewMatchers.Visibility.VISIBLE;
import static androidx.test.espresso.matcher.ViewMatchers.withContentDescription;
import static androidx.test.espresso.matcher.ViewMatchers.withEffectiveVisibility;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.junit.Assert.assertTrue;

@RunWith(AndroidJUnit4.class)
public final class WorkspaceHelpDeviceTest {
    /** The folder Documents/Mint belongs to the user of the device. */
    @org.junit.Rule public final ProjectFolderRule projectFolder = new ProjectFolderRule();

    @Test public void lessonReferenceOpensEveryAnswerAndHidesInactiveGroups() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        String version = context.getPackageManager().getPackageInfo(context.getPackageName(), 0).versionName;
        try (ActivityScenario<WelcomeActivity> scenario = ActivityScenario.launch(
                WelcomeActivity.learnCatalogIntent(context))) {
            AtomicReference<Resources> localized = new AtomicReference<>();
            scenario.onActivity(activity -> {
                localized.set(activity.getResources());
                View reference = activity.findViewById(R.id.learn_workspace_reference);
                assertTrue(reference.isShown());
                assertTrue(reference.performClick());
            });
            Resources res = localized.get();
            String[] topics = res.getStringArray(R.array.help_topics);
            String[] bodies = res.getStringArray(R.array.help_bodies);
            String[] examples = res.getStringArray(R.array.help_examples);
            String[] legends = res.getStringArray(R.array.help_explanations);
            shown(res.getString(R.string.app_name) + " " + version);
            shown(topics[1]); // The lesson shortcut opens the views group.
            hidden(topics[0]);
            int[] groups = {R.string.help_group_start, R.string.help_group_views,
                    R.string.help_group_tools, R.string.help_group_advanced};
            int previous = 1;
            for (int group = 0; group < groups.length; group++) {
                String heading = res.getString(groups[group]);
                selectSection(heading);
                hidden(topics[WorkspaceHelp.GROUPS[previous][0]]);
                for (int topic : WorkspaceHelp.GROUPS[group]) {
                    onView(withText(topics[topic])).inRoot(isDialog()).perform(scrollTo()).check((view, error) -> {
                        if (error != null) throw error;
                        assertTrue(view.isShown());
                        assertTrue(view.performClick());
                    });
                    // Each heading and the text up to the next one are views of their own.
                    for (String part : bodies[topic].split("(?m)^(?=# )|(?<=\\n)(?=# )")) {
                        String[] lines = part.strip().split("\n", part.startsWith("# ") ? 2 : 1);
                        for (String line : lines) shown(line.replaceFirst("^# ", "").strip());
                    }
                    shown(examples[topic]);
                    shown(legends[topic]);
                    onView(withText(res.getString(R.string.help_close))).inRoot(isDialog()).perform(click());
                }
                previous = group;
            }
            selectSection(res.getString(groups[previous]));
            hidden(topics[WorkspaceHelp.GROUPS[previous][0]]);
        }
    }

    // Sheet animations can move a button between pointer down and pointer up.
    // Exercise the visible control and verify its content before closing by touch.
    private static void selectSection(String heading) {
        onView(withContentDescription(heading)).inRoot(isDialog()).perform(scrollTo()).check((view, error) -> {
            if (error != null) throw error;
            assertTrue(view.isShown());
            assertTrue(view.performClick());
        });
    }

    private static void shown(String text) {
        onView(withText(text)).inRoot(isDialog()).check(matches(withEffectiveVisibility(VISIBLE)));
    }

    private static void hidden(String text) {
        onView(withText(text)).inRoot(isDialog()).check(matches(withEffectiveVisibility(GONE)));
    }
}
