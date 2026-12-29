package com.ccs.mint.ui;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.text.Spanned;
import android.text.style.BackgroundColorSpan;
import android.text.style.ClickableSpan;
import android.widget.TextView;

import androidx.lifecycle.ViewModelProvider;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.ccs.mint.provider.FaultDocumentsControl;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static androidx.test.espresso.Espresso.onData;
import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.longClick;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.Assert.*;

/**
 * Moves between pseudo-C, instructions, IR, blocks and source lines (TYPE-07, DBGDATA-06) and accepts a layout
 * (TYPE-05). The asset is app/hosttest/fixtures/layouts.c built with -O1 -g for arm64 and the path /build/demo/src.
 */
@RunWith(AndroidJUnit4.class)
public final class CodeNavigationDeviceTest {
    private static final long UPDATE = 0x4300, WALK = 0x4358;
    private static final String STORE = "*(uint64_t*)(object + 0x10) = ";
    @Rule public final LookRule look = new LookRule(WorkspaceLook.TABS);
    @Rule public final ProjectFolderRule folder = new ProjectFolderRule();
    private final Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();
    private final Context target = instrumentation.getTargetContext();
    private final Uri control = FaultDocumentsControl.control(target);
    private final String id = "navigation";
    private Path root;
    private String prefix, previousNotice, sourceDocument;
    private Uri tree;
    private Context context;
    private WorkspaceViewModel model;

    @Before public void createProject() throws Exception {
        root = Files.createTempDirectory(target.getCacheDir().toPath(), "mint-navigation-");
        prefix = root.getFileName() + "-";
        context = new ContextWrapper(target) {
            @Override public Context getApplicationContext() { return this; }
            @Override public File getFilesDir() { return root.toFile(); }
            @Override public SharedPreferences getSharedPreferences(String name, int mode) { return target.getSharedPreferences(prefix + name, mode); }
        };
        Path directory = Files.createDirectories(root.resolve("projects").resolve(id));
        try (InputStream input = instrumentation.getContext().getAssets().open("layouts.elf")) { Files.copy(input, directory.resolve("input.bin")); }
        SharedPreferences welcome = target.getSharedPreferences("mint", Context.MODE_PRIVATE);
        previousNotice = welcome.getString("beta_notice_seen", null);
        String version = target.getPackageManager().getPackageInfo(target.getPackageName(), 0).versionName;
        assertTrue(welcome.edit().putString("beta_notice_seen", version).commit());
    }

    @After public void removeProject() throws Exception {
        assertTrue(target.getSharedPreferences("mint", Context.MODE_PRIVATE).edit().putString("beta_notice_seen", previousNotice).commit());
        if (tree != null) try {
            target.getContentResolver().releasePersistableUriPermission(tree, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (SecurityException neverTaken) { /* The test failed before the folder was used. */ }
        if (sourceDocument != null) target.getContentResolver().call(control, "delete", sourceDocument, null);
        if (model != null) assertTrue(model.worker().awaitTermination(15, TimeUnit.SECONDS));
        ProjectFolderRule.await();
        target.deleteSharedPreferences(prefix + "project-" + id);
        target.deleteSharedPreferences(prefix + "projects");
        try (Stream<Path> files = Files.walk(root)) {
            for (Path path : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
        }
    }

    private ActivityScenario<WorkspaceActivity> open(long function, String expected) throws Exception {
        assertTrue(target.getSharedPreferences(prefix + "project-" + id, Context.MODE_PRIVATE).edit()
                .putString("name", "Navigation").putLong("selected", function).putInt("pane", Pane.C).commit());
        ActivityScenario<WorkspaceActivity> scenario = ActivityScenario.launch(WorkspaceActivity.class);
        scenario.onActivity(activity -> {
            model = new ViewModelProvider(activity).get(WorkspaceViewModel.class);
            model.openSavedProject(context, id);
        });
        awaitText(scenario, expected);
        return scenario;
    }

    private static String code(ActivityScenario<WorkspaceActivity> scenario) {
        String[] found = new String[1];
        scenario.onActivity(activity -> {
            TextView text = activity.findViewById(R.id.text);
            found[0] = text.isShown() ? text.getText().toString() : "";
        });
        return found[0];
    }

    private static void awaitText(ActivityScenario<WorkspaceActivity> scenario, String expected) throws InterruptedException {
        long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (!code(scenario).contains(expected)) {
            assertTrue("no " + expected + " in\n" + code(scenario), System.nanoTime() < limit);
            Thread.sleep(50);
        }
    }

    private static void awaitView(org.hamcrest.Matcher<android.view.View> view, boolean dialog) throws InterruptedException {
        long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (true) {
            try {
                if (dialog) onView(view).inRoot(isDialog()).check(matches(isDisplayed()));
                else onView(view).check(matches(isDisplayed()));
                return;
            } catch (androidx.test.espresso.NoMatchingViewException | androidx.test.espresso.NoMatchingRootException | AssertionError notYet) {
                if (System.nanoTime() >= limit) throw notYet;
                Thread.sleep(50);
            }
        }
    }

    private static String marked(ActivityScenario<WorkspaceActivity> scenario) {
        String[] found = {""};
        scenario.onActivity(activity -> {
            CharSequence text = activity.<TextView>findViewById(R.id.text).getText();
            if (text instanceof Spanned) for (BackgroundColorSpan span : ((Spanned) text).getSpans(0, text.length(), BackgroundColorSpan.class))
                found[0] += text.subSequence(((Spanned) text).getSpanStart(span), ((Spanned) text).getSpanEnd(span)) + "\n";
        });
        return found[0];
    }

    private static void menu(ActivityScenario<WorkspaceActivity> scenario, String address, int action) throws InterruptedException {
        awaitView(withText(containsString(address + "  ")), false);
        onView(withText(containsString(address + "  "))).perform(longClick());
        onData(is(label(scenario, action))).inRoot(isDialog()).perform(click());
    }

    @Test public void aStatementAndItsInstructionsLeadToEachOther() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            scenario.onActivity(activity -> {
                TextView text = activity.findViewById(R.id.text);
                Spanned code = (Spanned) text.getText();
                int at = code.toString().indexOf(STORE) + STORE.length() - 2;
                ClickableSpan[] links = code.getSpans(at, at, ClickableSpan.class);
                assertEquals("One link for the statement", 1, links.length);
                links[0].onClick(text);
            });
            awaitView(withText(containsString("00004328  ")), false);
            menu(scenario, "00004328", R.string.address_show_pseudo_c);
            awaitText(scenario, STORE);
            long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (marked(scenario).isEmpty() && System.nanoTime() < limit) Thread.sleep(50);
            assertTrue(marked(scenario), marked(scenario).trim().startsWith(STORE) && marked(scenario).trim().indexOf('\n') < 0);

            onView(withText(R.string.pane_disasm)).perform(click());
            menu(scenario, "00004328", R.string.address_show_ir);
            awaitText(scenario, "0x4328:");
            limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (marked(scenario).isEmpty() && System.nanoTime() < limit) Thread.sleep(50);
            assertTrue(marked(scenario), marked(scenario).contains("store") && !marked(scenario).contains("load"));
        }
    }

    @Test public void settingsReturnToTheSameCodeWithLinksWhenColorsAreOff() throws Exception {
        SharedPreferences preferences = UiSettings.preferences(target);
        boolean hadColors = preferences.contains(UiSettings.COLORS);
        boolean colors = preferences.getBoolean(UiSettings.COLORS, true);
        preferences.edit().putBoolean(UiSettings.COLORS, true).apply();
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            String settings = label(scenario, R.string.settings_title);
            String codeTab = label(scenario, R.string.settings_code);
            String highlighting = label(scenario, R.string.settings_colors);
            onView(withId(R.id.project_actions)).perform(click());
            press(withText(settings));
            // A touch gets lost while the window of the settings is still moving in.
            onView(androidx.test.espresso.matcher.ViewMatchers.withContentDescription(codeTab)).check((view, missing) -> {
                if (missing != null) throw missing;
                assertTrue(view.performClick());
            });
            onView(androidx.test.espresso.matcher.ViewMatchers.withContentDescription(highlighting))
                    .check((view, missing) -> {
                        if (missing != null) throw missing;
                        view.performClick();
                        assertFalse(((android.widget.CompoundButton) view).isChecked());
                    });
            androidx.test.espresso.Espresso.pressBack();
            // The workspace can show the old code for a moment before it takes over the settings.
            java.util.concurrent.atomic.AtomicBoolean refreshed = new java.util.concurrent.atomic.AtomicBoolean();
            for (long end = android.os.SystemClock.uptimeMillis() + 10_000; !refreshed.get() && android.os.SystemClock.uptimeMillis() < end; android.os.SystemClock.sleep(50))
                scenario.onActivity(activity -> refreshed.set(!activity.uiSettings().syntaxColors()));
            assertTrue("The workspace kept the old settings", refreshed.get());
            awaitText(scenario, STORE);
            scenario.onActivity(activity -> {
                assertFalse(activity.uiSettings().syntaxColors());
                TextView text = activity.findViewById(R.id.text);
                Spanned code = (Spanned) text.getText();
                int at = code.toString().indexOf(STORE) + STORE.length() - 2;
                ClickableSpan[] links = code.getSpans(at, at, ClickableSpan.class);
                assertEquals(1, links.length);
                links[0].onClick(text);
            });
            awaitView(withText(containsString("00004328  ")), false);
        } finally {
            // The process can end right after the test, and then a write in the background is lost.
            if (hadColors) assertTrue(preferences.edit().putBoolean(UiSettings.COLORS, colors).commit());
            else assertTrue(preferences.edit().remove(UiSettings.COLORS).commit());
        }
    }

    @Test public void aSourceLineOpensOnlyFromAFolderThatTheUserChose() throws Exception {
        StringBuilder source = new StringBuilder();
        for (int line = 1; line <= 40; line++) source.append("source text ").append(line).append('\n');
        Bundle bytes = new Bundle();
        bytes.putByteArray("bytes", source.toString().getBytes(StandardCharsets.UTF_8));
        Instrumentation.ActivityMonitor picker = null;
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            onView(withText(R.string.pane_disasm)).perform(click());
            menu(scenario, "00004328", R.string.address_show_source);
            awaitView(withText(R.string.source_choose_folder), true);
            // No file is there yet: the folder is refused and nothing is opened.
            tree = Uri.parse(target.getContentResolver().call(control, "grantTree", null, null).getString("tree"));
            picker = instrumentation.addMonitor(new IntentFilter(Intent.ACTION_OPEN_DOCUMENT_TREE), new Instrumentation.ActivityResult(Activity.RESULT_OK, new Intent().setData(tree)), true);
            onView(withText(R.string.source_choose)).inRoot(isDialog()).perform(click());
            awaitView(withText(R.string.source_not_in_folder), true);
            onView(withText(R.string.ws_close)).inRoot(isDialog()).perform(click());

            sourceDocument = target.getContentResolver().call(control, "create", "layouts.c", bytes).getString("id");
            menu(scenario, "00004328", R.string.address_show_source);
            awaitView(withText(R.string.source_choose_folder), true);
            onView(withText(R.string.source_choose)).inRoot(isDialog()).perform(click());
            awaitView(withText(containsString("source text 10")), true);
            onView(withText("/build/demo/src/layouts.c:10")).inRoot(isDialog()).check(matches(isDisplayed()));
            onView(withText(R.string.ws_close)).inRoot(isDialog()).perform(click());
            // The rule is kept, so the next line needs no question.
            menu(scenario, "0000432c", R.string.address_show_source);
            awaitView(withText(containsString("source text 11")), true);
            onView(withText(R.string.ws_close)).inRoot(isDialog()).perform(click());
        } finally {
            if (picker != null) instrumentation.removeMonitor(picker);
        }
    }

    @Test public void anAcceptedLayoutNamesTheFieldsAndUndoRemovesIt() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(WALK, "walk(")) {
            assertFalse(code(scenario).contains(")->field_"));
            tool(scenario, R.string.ws_layouts);
            awaitView(withText(R.string.ws_layouts), true);
            onData(containsString("field_8")).inRoot(isDialog()).atPosition(0).perform(click());
            awaitView(withText(R.string.ws_layout_accept), true);
            onView(withText(R.string.ws_layout_accept)).inRoot(isDialog()).perform(click());
            awaitText(scenario, ")->field_8");
            tool(scenario, R.string.ws_undo);
            long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            while (code(scenario).contains(")->field_8") || !code(scenario).contains("walk(")) {
                assertTrue(code(scenario), System.nanoTime() < limit);
                Thread.sleep(50);
            }
        }
    }

    /** The app's language may differ from the language of the test's context. */
    private static String label(ActivityScenario<WorkspaceActivity> scenario, int text) {
        String[] found = new String[1];
        scenario.onActivity(activity -> found[0] = activity.getString(text));
        return found[0];
    }

    private static void tool(ActivityScenario<WorkspaceActivity> scenario, int action) throws InterruptedException {
        onView(withId(R.id.project_actions)).perform(click());
        String group = label(scenario, R.string.ws_group_edit) + "  ";
        awaitView(withText(startsWith(group)), true);
        // The sheet slides in, so a touch could land beside the button that it was aimed at.
        press(withText(startsWith(group)));
        press(withText(action));
    }

    private static void press(org.hamcrest.Matcher<android.view.View> button) {
        onView(button).inRoot(isDialog()).check((view, missing) -> {
            if (missing != null) throw missing;
            assertTrue("The button is shown and answers", view.isShown() && view.performClick());
        });
    }
}
