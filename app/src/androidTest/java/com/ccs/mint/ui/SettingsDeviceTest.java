package com.ccs.mint.ui;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.os.BatteryManager;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.TextView;

import androidx.lifecycle.Lifecycle;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.google.android.material.slider.Slider;
import com.google.android.material.tabs.TabLayout;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.Map;
import java.util.Arrays;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.ViewMatchers.isAssignableFrom;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withContentDescription;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public final class SettingsDeviceTest {
    /** The folder Documents/Mint belongs to the user of the device. */
    @org.junit.Rule public final ProjectFolderRule projectFolder = new ProjectFolderRule();

    private final Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
    private final SharedPreferences settings = UiSettings.preferences(context);
    private final SharedPreferences locale = context.getSharedPreferences("mint_ui", Context.MODE_PRIVATE);
    private Map<String, ?> before;
    private String language;

    @Before public void prepare() {
        before = settings.getAll();
        language = locale.getString("language", null);
        assertTrue(locale.edit().putString("language", "en").commit());
        assertTrue(settings.edit().clear().commit());
    }

    @After public void restore() {
        SharedPreferences.Editor edit = settings.edit().clear();
        before.forEach((key, value) -> {
            if (value instanceof String) edit.putString(key, (String) value);
            else if (value instanceof Boolean) edit.putBoolean(key, (Boolean) value);
            else if (value instanceof Integer) edit.putInt(key, (Integer) value);
        });
        assertTrue(edit.commit());
        assertTrue(locale.edit().putString("language", language).commit());
    }

    @Test public void batteryLevelDoesNotRoundUpToFull() {
        Intent event = new Intent(Intent.ACTION_BATTERY_CHANGED).putExtra(BatteryManager.EXTRA_SCALE, 200)
                .putExtra(BatteryManager.EXTRA_LEVEL, 199).putExtra(BatteryManager.EXTRA_PLUGGED, BatteryManager.BATTERY_PLUGGED_USB);
        assertEquals(99, UiSettings.battery(event, false).percent);
        event.putExtra(BatteryManager.EXTRA_LEVEL, 200).putExtra(BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_FULL);
        PowerRules.State state = UiSettings.battery(event, true);
        assertEquals(100, state.percent);
        assertTrue(state.systemSaver && state.plugged && !state.charging);
        assertEquals(-1, UiSettings.battery(new Intent(), false).percent);
    }

    @Test public void openFromWelcomeAndSwitchToOled() {
        try (ActivityScenario<WelcomeActivity> welcome = ActivityScenario.launch(WelcomeActivity.class)) {
            onView(withId(R.id.welcome_settings)).perform(click());
            onView(withContentDescription("OLED")).perform(click());
            assertEquals(UiSettings.OLED, settings.getInt(UiSettings.THEME, -1));
            onView(withContentDescription("Back")).perform(click());
            // Back can return while the old activity is still stopped. Wait for
            // the actual lifecycle transition that reloads its preferences.
            long until = android.os.SystemClock.uptimeMillis() + 5000;
            while (welcome.getState() != Lifecycle.State.RESUMED
                    && android.os.SystemClock.uptimeMillis() < until) android.os.SystemClock.sleep(30);
            assertEquals(Lifecycle.State.RESUMED, welcome.getState());
            onView(withId(R.id.welcome_settings)).check(matches(isDisplayed()));
            welcome.onActivity(activity -> assertEquals(UiSettings.OLED, activity.uiSettings().theme));
        }
        try (ActivityScenario<SettingsActivity> scenario = ActivityScenario.launch(SettingsActivity.class)) {
            scenario.onActivity(activity -> {
                assertEquals(Configuration.UI_MODE_NIGHT_YES,
                        activity.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK);
                assertEquals(UiSettings.OLED, activity.uiSettings().theme);
            });
        }
    }

    @Test public void manualScaleAndLanguageAreAppliedAndResetKeepsLanguage() {
        float systemScale = context.getResources().getConfiguration().fontScale;
        settings.edit().putInt(UiSettings.SCALE, 125).putInt(UiSettings.FONT, 3)
                .putInt(UiSettings.THEME, UiSettings.LIGHT).apply();
        locale.edit().putString("language", "uk").apply();
        try (ActivityScenario<SettingsActivity> scenario = ActivityScenario.launch(SettingsActivity.class)) {
            scenario.onActivity(activity -> {
                assertEquals("Налаштування", activity.getString(R.string.settings_title));
                assertEquals(systemScale * 1.25f, activity.getResources().getConfiguration().fontScale, .01f);
                TextView title = (TextView) findLabel(activity.findViewById(R.id.settings_body),
                        activity.getString(R.string.settings_font));
                assertEquals(Typeface.create("serif", Typeface.NORMAL), title.getTypeface());
                activity.<com.google.android.material.appbar.MaterialToolbar>findViewById(R.id.settings_toolbar)
                        .getMenu().performIdentifierAction(0, 0);
            });
            onView(withId(android.R.id.button1)).inRoot(isDialog()).perform(click());
            assertTrue(settings.getAll().isEmpty());
            assertEquals("uk", MintActivity.language(context));
        }
    }

    @Test public void editingAnOldDraftCannotUndoANewerRuleList() {
        try (ActivityScenario<SettingsActivity> scenario = ActivityScenario.launch(SettingsActivity.class)) {
            scenario.onActivity(activity -> {
                go(activity, 3);
                tap(activity, R.string.settings_high);
            });
            String newer = PowerRules.encode(java.util.Collections.singletonList(
                    new PowerRules.Rule("Newer", true, PowerRules.LE, 30, 0, UiSettings.SAVER, -1)));
            settings.edit().putString(UiSettings.RULES, newer).apply();
            onView(withText("Save")).inRoot(isDialog()).perform(click());
            assertEquals(newer, settings.getString(UiSettings.RULES, ""));
            scenario.onActivity(activity -> assertEquals("Newer", activity.uiSettings().rules.get(0).name));
        }
    }

    @Test public void moveOverlappingRulesAndDeleteOnlyAfterConfirmation() {
        PowerRules.Rule high = new PowerRules.Rule("High", true, PowerRules.GT, 50, 0, UiSettings.BALANCED, -1);
        PowerRules.Rule full = new PowerRules.Rule("Full", true, PowerRules.EQ, 100, 0, UiSettings.PERFORMANCE, -1);
        settings.edit().putString(UiSettings.RULES, PowerRules.encode(Arrays.asList(high, full))).apply();
        try (ActivityScenario<SettingsActivity> scenario = ActivityScenario.launch(SettingsActivity.class)) {
            scenario.onActivity(activity -> go(activity, 3));
            onView(withContentDescription("Actions for High")).perform(click());
            onView(withText("Move down")).perform(click());
            scenario.onActivity(activity -> assertEquals("Full", activity.uiSettings().rules.get(0).name));
            onView(withContentDescription("Actions for Full")).perform(click());
            onView(withText("Delete")).perform(click());
            scenario.onActivity(activity -> assertEquals(2, activity.uiSettings().rules.size()));
            onView(withId(android.R.id.button1)).inRoot(isDialog()).perform(click());
            scenario.onActivity(activity -> {
                assertEquals(1, activity.uiSettings().rules.size());
                assertEquals("High", activity.uiSettings().rules.get(0).name);
            });
        }
    }

    @Test public void codePreferencesAndPowerSurviveRecreation() {
        try (ActivityScenario<SettingsActivity> scenario = ActivityScenario.launch(SettingsActivity.class)) {
            scenario.onActivity(activity -> {
                go(activity, 1);
                tap(activity, R.string.settings_wrap);
                tap(activity, R.string.settings_bold);
                tap(activity, R.string.settings_colors);
                go(activity, 2);
                tap(activity, R.string.settings_power_saver);
            });
            scenario.recreate();
            scenario.onActivity(activity -> {
                assertEquals(2, activity.<TabLayout>findViewById(R.id.settings_tabs).getSelectedTabPosition());
                UiSettings s = activity.uiSettings();
                assertTrue(s.saver() && s.wrapLines() && !s.syntaxColors() && s.codeTypeface().isBold());
            });
        }
    }

    @Test public void rulesSaveAndSimulatorDoesNotChangeLiveState() {
        try (ActivityScenario<SettingsActivity> scenario = ActivityScenario.launch(SettingsActivity.class)) {
            scenario.onActivity(activity -> {
                go(activity, 3);
                tap(activity, R.string.settings_full);
            });
            onView(withText("Save")).inRoot(isDialog()).perform(click());
            scenario.onActivity(activity -> tap(activity, R.string.settings_high));
            onView(withText("Save")).inRoot(isDialog()).perform(click());
            Map<String, ?> prefs = settings.getAll();
            scenario.onActivity(activity -> {
                assertEquals(2, activity.uiSettings().rules.size());
                tap(activity, R.string.simulator_title);
            });
            for (int percent : new int[]{50, 51, 99, 100}) {
                onView(isAssignableFrom(Slider.class)).inRoot(isDialog()).check((view, error) -> {
                    if (error != null) throw error;
                    ((Slider) view).setValue(percent);
                });
                onView(withText(percent == 100 ? "Full charge" : percent == 50 ? "No matching rule" : "Above 50%"))
                        .inRoot(isDialog()).check(matches(isDisplayed()));
            }
            androidx.test.espresso.Espresso.pressBack();
            assertEquals(prefs, settings.getAll());
            scenario.onActivity(activity -> {
                tap(activity, R.string.settings_automatic);
                assertNull(activity.uiSettings().active);
                assertFalse(activity.uiSettings().enabled(UiSettings.AUTOMATIC));
            });
            scenario.moveToState(Lifecycle.State.CREATED);
            assertTrue(settings.edit().remove(UiSettings.RULES).commit());
            scenario.moveToState(Lifecycle.State.RESUMED);
            scenario.onActivity(activity -> assertTrue(activity.uiSettings().rules.isEmpty()));
        }
    }

    @Test public void saverOverridesKeepAwakeOnlyInWorkspace() {
        settings.edit().putInt(UiSettings.AWAKE, 2).putInt(UiSettings.POWER, UiSettings.BALANCED)
                .putInt(UiSettings.BRIGHTNESS, 30).putInt(UiSettings.CODE_SIZE, 18)
                .putBoolean(UiSettings.BOLD, true).apply();
        try (ActivityScenario<WorkspaceActivity> scenario = ActivityScenario.launch(WorkspaceActivity.class)) {
            scenario.onActivity(activity -> {
                WindowManager.LayoutParams window = activity.getWindow().getAttributes();
                assertNotEquals(0, window.flags & WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                assertEquals(-1f, window.screenBrightness, 0.001f);
                TextView code = activity.findViewById(R.id.text);
                assertEquals(Typeface.BOLD, code.getTypeface().getStyle());
                assertEquals(18f * code.getResources().getDisplayMetrics().scaledDensity, code.getTextSize(), 1f);
                settings.edit().putInt(UiSettings.POWER, UiSettings.SAVER).apply();
                activity.refreshSettings();
                window = activity.getWindow().getAttributes();
                assertEquals(0, window.flags & WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                assertEquals(.3f, window.screenBrightness, 0.001f);
            });
        }
        try (ActivityScenario<SettingsActivity> scenario = ActivityScenario.launch(SettingsActivity.class)) {
            scenario.onActivity(activity ->
                    assertEquals(-1f, activity.getWindow().getAttributes().screenBrightness, 0.001f));
        }
    }

    private static void go(SettingsActivity activity, int page) {
        activity.<TabLayout>findViewById(R.id.settings_tabs).getTabAt(page).select();
    }

    private static void tap(SettingsActivity activity, int title) {
        View view = findLabel(activity.findViewById(R.id.settings_body), activity.getString(title));
        assertNotNull(activity.getString(title), view);
        while (!view.isClickable()) view = (View) view.getParent();
        assertTrue(view.performClick());
    }

    private static View findLabel(View view, String label) {
        if (view instanceof TextView && label.contentEquals(((TextView) view).getText())) return view;
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) {
                View child = findLabel(group.getChildAt(i), label);
                if (child != null) return child;
            }
        }
        return null;
    }
}
