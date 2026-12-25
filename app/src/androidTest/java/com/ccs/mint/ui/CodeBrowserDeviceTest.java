package com.ccs.mint.ui;

import android.app.Instrumentation;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import android.graphics.Rect;
import android.os.SystemClock;
import android.text.Layout;
import android.text.Spanned;
import android.text.style.BackgroundColorSpan;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MenuItem;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.widget.EditText;
import android.widget.TextView;

import androidx.lifecycle.ViewModelProvider;
import androidx.recyclerview.widget.RecyclerView;
import androidx.test.core.app.ActivityScenario;
import androidx.test.espresso.NoMatchingRootException;
import androidx.test.espresso.NoMatchingViewException;
import androidx.test.espresso.action.CoordinatesProvider;
import androidx.test.espresso.action.GeneralClickAction;
import androidx.test.espresso.action.Press;
import androidx.test.espresso.action.Tap;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;
import com.ccs.mint.ui.components.DockLayout;
import com.ccs.mint.ui.components.ToolWindow;
import com.google.android.material.tabs.TabLayout;

import org.hamcrest.CustomTypeSafeMatcher;
import org.hamcrest.Matcher;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.stream.Stream;

import static androidx.test.espresso.Espresso.onData;
import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.Espresso.pressBack;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.doubleClick;
import static androidx.test.espresso.action.ViewActions.longClick;
import static androidx.test.espresso.action.ViewActions.pressImeActionButton;
import static androidx.test.espresso.action.ViewActions.replaceText;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.RootMatchers.isPlatformPopup;
import static androidx.test.espresso.matcher.ViewMatchers.isAssignableFrom;
import static androidx.test.espresso.matcher.ViewMatchers.isDescendantOfA;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/**
 * The look with the windows, menus and keys of Ghidra: one address in every window, the way back, and the setting
 * itself. The same tests run on a phone, which shows one window at a time, and on a tablet. The asset is
 * app/hosttest/fixtures/layouts.c built with -O1 -g for arm64.
 */
@RunWith(AndroidJUnit4.class)
public final class CodeBrowserDeviceTest {
    private static final long UPDATE = 0x4300, WALK = 0x4358;
    private static final String STORE = "*(uint64_t*)(object + 0x10) = ";
    /** An instruction of walk that jumps, and where it goes. */
    private static final String BRANCH = "00004360", BRANCH_TARGET = "00004398";
    private final Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();
    private final Context target = instrumentation.getTargetContext();
    private final String id = "windows";
    private SharedPreferences settings;
    private Map<String, ?> kept;
    private Path root;
    private String prefix, previousNotice;
    private Context context;
    private WorkspaceViewModel model;

    @Before public void createProject() throws Exception {
        root = Files.createTempDirectory(target.getCacheDir().toPath(), "mint-windows-");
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
        // The look and the places of the windows belong to the user of the device, who gets them back.
        settings = target.getSharedPreferences("mint_ui", Context.MODE_PRIVATE);
        kept = Map.copyOf(settings.getAll());
        WorkspaceLook.GHIDRA.save(target);
        assertTrue(settings.edit().remove("windows_closed").commit());
    }

    @After public void removeProject() throws Exception {
        SharedPreferences.Editor edit = settings.edit().clear();
        for (Map.Entry<String, ?> entry : kept.entrySet()) {
            if (entry.getValue() instanceof String value) edit.putString(entry.getKey(), value);
            else if (entry.getValue() instanceof Integer value) edit.putInt(entry.getKey(), value);
            else if (entry.getValue() instanceof Float value) edit.putFloat(entry.getKey(), value);
            else if (entry.getValue() instanceof Long value) edit.putLong(entry.getKey(), value);
            else if (entry.getValue() instanceof Boolean value) edit.putBoolean(entry.getKey(), value);
            else throw new AssertionError("a setting of another kind: " + entry.getKey());
        }
        assertTrue(edit.commit());
        assertTrue(target.getSharedPreferences("mint", Context.MODE_PRIVATE).edit().putString("beta_notice_seen", previousNotice).commit());
        if (model != null) assertTrue(model.worker().awaitTermination(15, TimeUnit.SECONDS));
        target.deleteSharedPreferences(prefix + "project-" + id);
        target.deleteSharedPreferences(prefix + "projects");
        try (Stream<Path> files = Files.walk(root)) {
            for (Path path : files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
        }
    }

    private ActivityScenario<WorkspaceActivity> open(long function, String expected) throws Exception {
        assertTrue(target.getSharedPreferences(prefix + "project-" + id, Context.MODE_PRIVATE).edit()
                .putString("name", "Windows").putLong("selected", function).putInt("pane", Pane.C).commit());
        ActivityScenario<WorkspaceActivity> scenario = ActivityScenario.launch(WorkspaceActivity.class);
        scenario.onActivity(activity -> {
            model = new ViewModelProvider(activity).get(WorkspaceViewModel.class);
            model.openSavedProject(context, id);
        });
        awaitText(scenario, R.id.text, expected);
        return scenario;
    }

    @Test public void aRowAndItsStatementMarkEachOther() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            touchRow(scenario, "00004328", click());
            front(scenario, R.id.window_decompile);
            await(scenario, "the statement of the row", activity -> marked(activity).startsWith(STORE));
            scenario.onActivity(activity -> assertEquals("one line", -1, marked(activity).indexOf('\n')));

            touchCode("return ");
            await(scenario, "another address", activity -> !"00004328".contentEquals(shown(activity, R.id.status_address)));
            front(scenario, R.id.window_listing);
            await(scenario, "the row of the statement", activity -> selectedRow(activity).startsWith(shown(activity, R.id.status_address)));
        }
    }

    @Test public void theMenuOfARowOpensTheOtherWindowsAtItsAddress() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            touchRow(scenario, "00004328", longClick());
            choose(scenario, R.string.address_show_ir);
            await(scenario, "the operations of the instruction", activity -> isFront(activity, R.id.window_ir) && lines(activity, R.id.ir_text).contains("store"));
            scenario.onActivity(activity -> assertFalse(lines(activity, R.id.ir_text), lines(activity, R.id.ir_text).contains("load")));

            touchRow(scenario, "00004328", longClick());
            choose(scenario, R.string.show_in_decompile);
            await(scenario, "the statement of the instruction", activity -> isFront(activity, R.id.window_decompile) && marked(activity).startsWith(STORE));
        }
    }

    @Test public void aSecondTouchFollowsARowAndBackReturnsToIt() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(WALK, "walk(")) {
            touchRow(scenario, BRANCH, click());
            awaitText(scenario, R.id.status_address, BRANCH);
            // The two touches of a double click must not run into the one before them.
            Thread.sleep(ViewConfiguration.getDoubleTapTimeout() + 200L);
            touchRow(scenario, BRANCH, doubleClick());
            awaitText(scenario, R.id.status_address, BRANCH_TARGET);
            pressBack();
            awaitText(scenario, R.id.status_address, BRANCH);
            key(KeyEvent.KEYCODE_DPAD_RIGHT, KeyEvent.META_ALT_ON);
            awaitText(scenario, R.id.status_address, BRANCH_TARGET);
        }
    }

    @Test public void theKeysOfGhidraMoveThroughTheProgram() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            goTo(scenario, "walk");
            awaitText(scenario, R.id.status_address, "00004358");
            key(KeyEvent.KEYCODE_DPAD_LEFT, KeyEvent.META_ALT_ON);
            awaitText(scenario, R.id.status_address, "00004300");
            key(KeyEvent.KEYCODE_DPAD_RIGHT, KeyEvent.META_ALT_ON);
            awaitText(scenario, R.id.status_address, "00004358");

            // The arrows select one row after another, and Enter goes where the instruction leads.
            touchRow(scenario, "00004358", click());
            key(KeyEvent.KEYCODE_DPAD_DOWN, 0);
            awaitText(scenario, R.id.status_address, "0000435c");
            key(KeyEvent.KEYCODE_DPAD_DOWN, 0);
            awaitText(scenario, R.id.status_address, BRANCH);
            key(KeyEvent.KEYCODE_ENTER, 0);
            awaitText(scenario, R.id.status_address, BRANCH_TARGET);
        }
    }

    @Test public void aNewScreenKeepsThePlaceAndTheWayBack() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            goTo(scenario, "walk");
            awaitText(scenario, R.id.status_address, "00004358");
            scenario.recreate();
            awaitText(scenario, R.id.text, "walk(");
            awaitText(scenario, R.id.status_address, "00004358");
            pressBack();
            awaitText(scenario, R.id.status_address, "00004300");
            awaitText(scenario, R.id.text, STORE);
        }
    }

    @Test public void aClosedWindowStaysClosedUntilTheMenuOpensIt() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            assumeTrue("A phone shows one window at a time", isTablet(scenario));
            onView(allOf(withId(R.id.window_close), isDescendantOfA(withId(R.id.window_types)))).perform(click());
            onView(withId(R.id.window_types)).check(matches(not(isDisplayed())));
            scenario.recreate();
            awaitText(scenario, R.id.text, STORE);
            onView(withId(R.id.window_types)).check(matches(not(isDisplayed())));
            command(scenario, R.string.menu_window, R.string.window_types);
            onView(withId(R.id.window_types)).check(matches(isDisplayed()));
        }
    }

    @Test public void anAcceptedLayoutNamesTheFieldsAndUndoRemovesIt() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(WALK, "walk(")) {
            scenario.onActivity(activity -> assertFalse(shown(activity, R.id.text).contains(")->field_")));
            command(scenario, R.string.ws_group_edit, R.string.menu_create_structure);
            awaitView(withText(R.string.ws_layouts));
            onData(containsString("field_8")).inRoot(isDialog()).atPosition(0).perform(click());
            awaitView(withText(R.string.ws_layout_accept));
            onView(withText(R.string.ws_layout_accept)).inRoot(isDialog()).perform(click());
            awaitText(scenario, R.id.text, ")->field_8");
            command(scenario, R.string.ws_group_edit, R.string.menu_undo);
            await(scenario, "the code without the layout", activity -> shown(activity, R.id.text).contains("walk(") && !shown(activity, R.id.text).contains(")->field_8"));
        }
    }

    /** The user can change the look in the middle of the work: the analysis, the address and the way back stay. */
    @Test public void theLookIsASettingThatKeepsTheProgram() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            MintSession session = model.session();
            touchRow(scenario, "00004328", click());
            awaitText(scenario, R.id.status_address, "00004328");
            command(scenario, R.string.ws_group_edit, R.string.menu_look);
            awaitView(withText(startsWith(label(scenario, R.string.look_tabs))));
            onView(withText(startsWith(label(scenario, R.string.look_tabs)))).inRoot(isDialog()).perform(click());
            await(scenario, "the tabs of Mint", activity -> activity.findViewById(R.id.nav) != null && activity.findViewById(R.id.window_listing) == null);
            assertSame(WorkspaceLook.TABS, WorkspaceLook.of(target));
            onView(withText(R.string.pane_disasm)).perform(click());
            await(scenario, "the same instruction", activity -> hasRow(activity, "00004328  "));

            onView(withId(R.id.project_actions)).perform(click());
            String group = label(scenario, ProjectActions.GROUPS[4]);
            awaitView(withText(startsWith(group + "  ")));
            press(withText(startsWith(group + "  ")));
            press(withText(label(scenario, R.string.look_title)));
            awaitView(withText(startsWith(label(scenario, R.string.look_ghidra))));
            onView(withText(startsWith(label(scenario, R.string.look_ghidra)))).inRoot(isDialog()).perform(click());
            await(scenario, "the windows of Ghidra", activity -> activity.findViewById(R.id.nav) == null && activity.findViewById(R.id.window_listing) != null);
            awaitText(scenario, R.id.status_address, "00004328");
            assertSame("the program is not opened again", session, model.session());
        }
    }

    // ------------------------------------------------------------- the screen

    /** The text of a view, or nothing while the view is not on the screen. */
    private static String shown(WorkspaceActivity activity, int view) {
        TextView text = activity.findViewById(view);
        return text != null && text.isShown() ? text.getText().toString() : "";
    }

    /** The lines that a code window marks for the current address. */
    private static String lines(WorkspaceActivity activity, int view) {
        StringBuilder found = new StringBuilder();
        Spanned text = (Spanned) activity.<TextView>findViewById(view).getText();
        for (BackgroundColorSpan span : text.getSpans(0, text.length(), BackgroundColorSpan.class)) {
            int from = text.getSpanStart(span), to = text.getSpanEnd(span);
            // The word that the user chose has a colour of its own inside of such a line.
            if (from == 0 || text.charAt(from - 1) == '\n') found.append(text.subSequence(from, to)).append('\n');
        }
        return found.toString().trim();
    }

    private static String marked(WorkspaceActivity activity) { return lines(activity, R.id.text); }

    private static String selectedRow(WorkspaceActivity activity) {
        RecyclerView list = activity.findViewById(R.id.list);
        for (int i = 0; i < list.getChildCount(); i++)
            if (list.getChildAt(i).isSelected() && list.getChildAt(i) instanceof TextView row && !row.getText().toString().startsWith(" ")) return row.getText().toString();
        return "";
    }

    private static boolean hasRow(WorkspaceActivity activity, String start) {
        RecyclerView list = activity.findViewById(R.id.list);
        if (list == null || !list.isShown()) return false;
        for (int i = 0; i < list.getChildCount(); i++) if (startsWith(list.getChildAt(i), start)) return true;
        return false;
    }

    private static boolean startsWith(View view, String start) {
        if (view instanceof TextView text) return text.getText().toString().startsWith(start);
        if (view instanceof android.view.ViewGroup group) for (int i = 0; i < group.getChildCount(); i++) if (startsWith(group.getChildAt(i), start)) return true;
        return false;
    }

    private static boolean isFront(WorkspaceActivity activity, int window) { return activity.findViewById(window).isShown(); }

    /** The app's language may differ from the language of the test's context. */
    private static String label(ActivityScenario<WorkspaceActivity> scenario, int text) {
        String[] found = new String[1];
        scenario.onActivity(activity -> found[0] = activity.getString(text));
        return found[0];
    }

    private static boolean isTablet(ActivityScenario<WorkspaceActivity> scenario) {
        boolean[] found = new boolean[1];
        scenario.onActivity(activity -> found[0] = activity.findViewById(R.id.menu_bar) != null);
        return found[0];
    }

    // ---------------------------------------------------------------- waiting

    private static void awaitText(ActivityScenario<WorkspaceActivity> scenario, int view, String expected) throws InterruptedException {
        await(scenario, expected, activity -> shown(activity, view).contains(expected));
    }

    private static void await(ActivityScenario<WorkspaceActivity> scenario, String what, Predicate<WorkspaceActivity> done) throws InterruptedException {
        long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        String[] state = new String[1];
        while (true) {
            scenario.onActivity(activity -> state[0] = done.test(activity) ? null
                    : "status " + shown(activity, R.id.status_address) + ", code\n" + shown(activity, R.id.text));
            if (state[0] == null) return;
            assertTrue("no " + what + ": " + state[0], System.nanoTime() < limit);
            Thread.sleep(50);
        }
    }

    private static void awaitView(Matcher<View> view) throws InterruptedException {
        long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (true) {
            try {
                onView(view).inRoot(isDialog()).check(matches(isDisplayed()));
                return;
            } catch (NoMatchingViewException | NoMatchingRootException | AssertionError notYet) {
                if (System.nanoTime() >= limit) throw notYet;
                Thread.sleep(50);
            }
        }
    }

    // ---------------------------------------------------------- touches, keys

    /** Brings a window to the front of the ones in its place. Its neighbours on a tablet stay where they are. */
    private static void front(ActivityScenario<WorkspaceActivity> scenario, int window) {
        scenario.onActivity(activity -> {
            ToolWindow view = activity.findViewById(window);
            TabLayout.Tab tab = ((DockLayout) view.getParent()).tabOf(view);
            if (tab != null) tab.select();
        });
    }

    private static void touchRow(ActivityScenario<WorkspaceActivity> scenario, String address, androidx.test.espresso.ViewAction touch) throws InterruptedException {
        front(scenario, R.id.window_listing);
        await(scenario, "row " + address, activity -> hasRow(activity, address + "  "));
        onView(allOf(withText(startsWith(address + "  ")), isDescendantOfA(withId(R.id.window_listing)))).perform(touch);
    }

    /** Touches the first place of the Decompile window that shows a text, as a finger does. */
    private static void touchCode(String text) {
        CoordinatesProvider place = view -> {
            TextView code = (TextView) view;
            Layout layout = code.getLayout();
            int at = code.getText().toString().indexOf(text), line = layout.getLineForOffset(at);
            float x = code.getTotalPaddingLeft() + layout.getPrimaryHorizontal(at) + 4, y = code.getTotalPaddingTop() + (layout.getLineTop(line) + layout.getLineBottom(line)) / 2f;
            code.requestRectangleOnScreen(new Rect((int) x, (int) y - 1, (int) x + 1, (int) y + 1), true);
            int[] corner = new int[2];
            code.getLocationOnScreen(corner);
            return new float[]{corner[0] + x, corner[1] + y};
        };
        onView(withId(R.id.text)).check((view, missing) -> assertTrue(((TextView) view).getText().toString().contains(text)));
        onView(withId(R.id.text)).perform(new GeneralClickAction(Tap.SINGLE, place, Press.PINPOINT, InputDevice.SOURCE_TOUCHSCREEN, MotionEvent.BUTTON_PRIMARY));
    }

    private void key(int code, int meta) {
        long now = SystemClock.uptimeMillis();
        for (int action : new int[]{KeyEvent.ACTION_DOWN, KeyEvent.ACTION_UP}) instrumentation.sendKeySync(new KeyEvent(now, now, action, code, 0, meta));
        instrumentation.waitForIdleSync();
    }

    private void goTo(ActivityScenario<WorkspaceActivity> scenario, String place) throws InterruptedException {
        key(KeyEvent.KEYCODE_G, 0);
        awaitView(withText(label(scenario, R.string.menu_go_to).replace("…", "")));
        onView(isAssignableFrom(EditText.class)).inRoot(isDialog()).perform(replaceText(place), pressImeActionButton());
    }

    /** Chooses a command: from the menu bar of a tablet, or from the sheet of a phone. */
    private static void command(ActivityScenario<WorkspaceActivity> scenario, int menu, int command) throws InterruptedException {
        String name = label(scenario, menu);
        if (isTablet(scenario)) {
            onView(allOf(withText(name), isDescendantOfA(withId(R.id.menu_bar)))).perform(click());
            choose(scenario, command);
            return;
        }
        onView(withId(R.id.project_actions)).perform(click());
        awaitView(withText(startsWith(name + "  ")));
        // The sheet slides in, so a touch could land beside the button that it was aimed at.
        press(withText(startsWith(name + "  ")));
        press(withText(label(scenario, command)));
    }

    /** Touches a line of the menu that is open. */
    private static void choose(ActivityScenario<WorkspaceActivity> scenario, int command) {
        String name = label(scenario, command);
        onData(new CustomTypeSafeMatcher<MenuItem>("the command " + name) {
            @Override protected boolean matchesSafely(MenuItem item) { return name.contentEquals(String.valueOf(item.getTitle())); }
        }).inRoot(isPlatformPopup()).perform(click());
    }

    private static void press(Matcher<View> button) {
        onView(button).inRoot(isDialog()).check((view, missing) -> {
            if (missing != null) throw missing;
            assertTrue("The button is shown and answers", view.isShown() && view.performClick());
        });
    }
}
