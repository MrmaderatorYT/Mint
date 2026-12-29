package com.ccs.mint.ui;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.view.MenuItem;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;

import org.hamcrest.CustomTypeSafeMatcher;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.Description;
import org.junit.runner.RunWith;
import org.junit.runners.model.Statement;

import java.util.concurrent.atomic.AtomicReference;

import static androidx.test.espresso.Espresso.onData;
import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.scrollTo;
import static androidx.test.espresso.matcher.RootMatchers.isPlatformPopup;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/** Every place with the heart opens the page of the studio. The tools of the tabs are in {@link WorkspaceOpeningUiTest}. */
@RunWith(AndroidJUnit4.class)
public final class SupportLinkDeviceTest {
    @Rule public final ProjectFolderRule folder = new ProjectFolderRule();

    private final Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();
    private final Context target = instrumentation.getTargetContext();
    private final SharedPreferences mint = target.getSharedPreferences("mint", Context.MODE_PRIVATE);
    private final Browser browser = new Browser();
    private String notice;

    @Before public void watchTheBrowser() throws Exception {
        notice = mint.getString("beta_notice_seen", null);
        String version = target.getPackageManager().getPackageInfo(target.getPackageName(), 0).versionName;
        assertTrue(mint.edit().putString("beta_notice_seen", version).commit());
        instrumentation.addMonitor(browser);
    }

    @After public void restore() {
        instrumentation.removeMonitor(browser);
        assertTrue(mint.edit().putString("beta_notice_seen", notice).commit());
    }

    @Test public void theStartWindow() {
        try (ActivityScenario<WelcomeActivity> scenario = ActivityScenario.launch(WelcomeActivity.class)) {
            onView(withId(R.id.welcome_support)).perform(click());
            browser.check();
        }
    }

    @Test public void theSettings() {
        try (ActivityScenario<SettingsActivity> scenario = ActivityScenario.launch(SettingsActivity.class)) {
            onView(withText(R.string.support_mint)).perform(scrollTo(), click());
            browser.check();
        }
    }

    @Test public void theHelpMenuOfTheWindows() throws Throwable {
        new LookRule(WorkspaceLook.GHIDRA).apply(new Statement() {
            @Override public void evaluate() {
                try (ActivityScenario<WorkspaceActivity> scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
                    AtomicReference<String> line = new AtomicReference<>();
                    scenario.onActivity(activity -> line.set(activity.getString(R.string.support_mint)));
                    onView(withText(R.string.menu_help)).perform(click());
                    onData(new CustomTypeSafeMatcher<MenuItem>("the support line") {
                        @Override protected boolean matchesSafely(MenuItem item) { return line.get().contentEquals(item.getTitle()); }
                    }).inRoot(isPlatformPopup()).perform(click());
                    browser.check();
                }
            }
        }, Description.EMPTY).evaluate();
    }

    /** Takes the place of the browser and remembers what it was to show. */
    static final class Browser extends Instrumentation.ActivityMonitor {
        private volatile Intent opened;

        @Override public Instrumentation.ActivityResult onStartActivity(Intent intent) {
            if (!Intent.ACTION_VIEW.equals(intent.getAction())) return null;
            opened = intent;
            return new Instrumentation.ActivityResult(Activity.RESULT_CANCELED, null);
        }

        void check() {
            InstrumentationRegistry.getInstrumentation().waitForIdleSync();
            assertNotNull("nothing was opened", opened);
            assertEquals("https://www.patreon.com/c/cybercraft_studio", opened.getDataString());
        }
    }
}
