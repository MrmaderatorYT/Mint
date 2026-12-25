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
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.TextView;

import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.lifecycle.ViewModelProvider;
import androidx.recyclerview.widget.RecyclerView;
import androidx.test.core.app.ActivityScenario;
import androidx.test.espresso.NoMatchingRootException;
import androidx.test.espresso.NoMatchingViewException;
import androidx.test.espresso.ViewAssertion;
import androidx.test.espresso.ViewInteraction;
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
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.stream.Stream;

import static androidx.test.espresso.Espresso.onData;
import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.Espresso.pressBack;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.longClick;
import static androidx.test.espresso.action.ViewActions.pressImeActionButton;
import static androidx.test.espresso.action.ViewActions.replaceText;
import static androidx.test.espresso.action.ViewActions.scrollTo;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static androidx.test.espresso.matcher.RootMatchers.isPlatformPopup;
import static androidx.test.espresso.matcher.ViewMatchers.isAssignableFrom;
import static androidx.test.espresso.matcher.ViewMatchers.isDescendantOfA;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withContentDescription;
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
    @Rule public final LookRule look = new LookRule(WorkspaceLook.GHIDRA);
    @Rule public final ProjectFolderRule folder = new ProjectFolderRule();
    private final Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();
    private final Context target = instrumentation.getTargetContext();
    private final String id = "windows";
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
    }

    @After public void removeProject() throws Exception {
        assertTrue(target.getSharedPreferences("mint", Context.MODE_PRIVATE).edit().putString("beta_notice_seen", previousNotice).commit());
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
            touchRow(scenario, "00004328", 1);
            front(scenario, R.id.window_decompile);
            await(scenario, "the statement of the row", activity -> marked(activity).startsWith(STORE));
            scenario.onActivity(activity -> assertEquals("one line", -1, marked(activity).indexOf('\n')));

            touchCode("return (");
            await(scenario, "another address", activity -> !"00004328".contentEquals(shown(activity, R.id.status_address)));
            front(scenario, R.id.window_listing);
            await(scenario, "the row of the statement", activity -> selectedRow(activity).startsWith(shown(activity, R.id.status_address)));
        }
    }

    @Test public void theMenuOfARowOpensTheOtherWindowsAtItsAddress() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            holdRow(scenario, "00004328");
            choose(scenario, R.string.show_in_ir);
            await(scenario, "the operations of the instruction", activity -> isFront(activity, R.id.window_ir) && lines(activity, R.id.ir_text).contains("store"));
            scenario.onActivity(activity -> assertFalse(lines(activity, R.id.ir_text), lines(activity, R.id.ir_text).contains("load")));

            holdRow(scenario, "00004328");
            choose(scenario, R.string.show_in_decompile);
            await(scenario, "the statement of the instruction", activity -> isFront(activity, R.id.window_decompile) && marked(activity).startsWith(STORE));
        }
    }

    @Test public void aSecondTouchFollowsARowAndBackReturnsToIt() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(WALK, "walk(")) {
            touchRow(scenario, BRANCH, 1);
            awaitText(scenario, R.id.status_address, BRANCH);
            // The two touches of a double click must not run into the one before them.
            Thread.sleep(ViewConfiguration.getDoubleTapTimeout() + 200L);
            touchRow(scenario, BRANCH, 2);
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
            touchRow(scenario, "00004358", 1);
            key(KeyEvent.KEYCODE_DPAD_DOWN, 0);
            awaitText(scenario, R.id.status_address, "0000435c");
            key(KeyEvent.KEYCODE_DPAD_DOWN, 0);
            awaitText(scenario, R.id.status_address, BRANCH);
            key(KeyEvent.KEYCODE_ENTER, 0);
            awaitText(scenario, R.id.status_address, BRANCH_TARGET);
        }
    }

    /** Shift+F10 and the menu key of a keyboard open what a long touch on the selection opens. */
    @Test public void aKeyOpensTheMenuOfTheSelection() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            command(scenario, R.string.menu_window, R.string.window_listing);
            key(KeyEvent.KEYCODE_DPAD_DOWN, 0);
            awaitText(scenario, R.id.status_address, "00004304");
            key(KeyEvent.KEYCODE_F10, KeyEvent.META_SHIFT_ON);
            choose(scenario, R.string.show_in_ir);
            await(scenario, "the operations of the instruction", activity -> isFront(activity, R.id.window_ir) && lines(activity, R.id.ir_text).contains("load"));
            key(KeyEvent.KEYCODE_MENU, 0);
            choose(scenario, R.string.show_in_listing);
            await(scenario, "the keys in the Listing", activity -> activity.findViewById(R.id.window_listing).isFocused());
            awaitText(scenario, R.id.status_address, "00004304");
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

    /** Back returns to what was on the screen and not only to its address, also when the screen is a new one. */
    @Test public void backReturnsToTheSamePicture() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            front(scenario, R.id.window_decompile);
            touchCode("return (");
            await(scenario, "another address", activity -> !"00004300".contentEquals(shown(activity, R.id.status_address)));
            scenario.onActivity(activity -> {
                // The user reads on without choosing anything.
                activity.findViewById(R.id.list).scrollBy(0, 55);
                activity.findViewById(R.id.window_decompile).findViewById(R.id.text_scroll).scrollBy(0, 40);
                ((View) activity.findViewById(R.id.text).getParent()).scrollBy(90, 0);
            });
            String before = picture(scenario);
            assertTrue(before, before.contains("across 90"));
            goTo(scenario, "walk");
            awaitText(scenario, R.id.text, "walk(");
            pressBack();
            awaitPicture(scenario, before);
            scenario.recreate();
            awaitText(scenario, R.id.text, STORE);
            awaitPicture(scenario, before);
            key(KeyEvent.KEYCODE_DPAD_RIGHT, KeyEvent.META_ALT_ON);
            awaitText(scenario, R.id.text, "walk(");
        }
    }

    @Test public void aTextThatCouldBeSelectedIsMarkedAgain() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            front(scenario, R.id.window_decompile);
            for (boolean selectable : new boolean[]{true, false}) {
                onView(allOf(withContentDescription(label(scenario, R.string.window_more)), isDescendantOfA(withId(R.id.window_decompile)))).perform(click());
                choose(scenario, R.string.code_select);
                await(scenario, "a text to select: " + selectable, activity -> activity.<TextView>findViewById(R.id.text).isTextSelectable() == selectable);
            }
            touchCode(STORE);
            awaitText(scenario, R.id.status_address, "00004328");
            await(scenario, "the statement of the address", activity -> marked(activity).startsWith(STORE));
        }
    }

    /** The keys stay in the window in use, also when a folder there gets other rows. Tab leaves it. */
    @Test public void theKeysWorkInATree() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            command(scenario, R.string.menu_window, R.string.window_symbol_tree);
            await(scenario, "the keys in the Symbol Tree", activity -> activity.findViewById(R.id.window_symbol_tree).isFocused());
            int rows = rows(scenario);
            // From the function to its folder, which closes and opens again.
            key(KeyEvent.KEYCODE_DPAD_LEFT, 0);
            key(KeyEvent.KEYCODE_DPAD_LEFT, 0);
            assertTrue("the folder is closed", rows(scenario) < rows);
            key(KeyEvent.KEYCODE_DPAD_RIGHT, 0);
            assertEquals("the folder is open", rows, rows(scenario));
            // At the first and the last entry the keys have nowhere to go, and least of all to a button of the screen.
            for (int code : new int[]{KeyEvent.KEYCODE_PAGE_UP, KeyEvent.KEYCODE_DPAD_UP, KeyEvent.KEYCODE_PAGE_DOWN, KeyEvent.KEYCODE_DPAD_DOWN, KeyEvent.KEYCODE_DPAD_RIGHT}) {
                for (int i = 0; i < 3; i++) key(code, 0);
                scenario.onActivity(activity -> assertTrue("the keys stay", activity.findViewById(R.id.window_symbol_tree).isFocused()));
            }

            // The filter gives the keys to its first match, and Enter goes there.
            typeFilter(scenario, "walk");
            key(KeyEvent.KEYCODE_DPAD_DOWN, 0);
            key(KeyEvent.KEYCODE_ENTER, 0);
            awaitText(scenario, R.id.status_address, "00004358");
            awaitNoTyping(scenario, R.id.window_symbol_tree);

            command(scenario, R.string.menu_window, R.string.window_listing);
            await(scenario, "the keys in the Listing", activity -> activity.findViewById(R.id.window_listing).isFocused());
            key(KeyEvent.KEYCODE_TAB, 0);
            scenario.onActivity(activity -> assertFalse("Tab goes to the first button", activity.findViewById(R.id.window_listing).isFocused()));
            key(KeyEvent.KEYCODE_DPAD_DOWN, 0);
            scenario.onActivity(activity -> assertTrue("and an arrow comes back", activity.findViewById(R.id.window_listing).isFocused()));
            key(KeyEvent.KEYCODE_DPAD_DOWN, 0);
            awaitText(scenario, R.id.status_address, "0000435c");
        }
    }

    /** The keyboard of the screen covers a part of the windows, but neither the filter nor the matches. */
    @Test public void theKeyboardLeavesTheFilterAndItsMatchesInSight() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            command(scenario, R.string.menu_window, R.string.window_symbol_tree);
            // The window with the filter alone on the left is taller than what the keyboard leaves of a low screen.
            int[] neighbours = {0, R.id.window_program_trees, R.id.window_types};
            // The row stays under a finger that is slower than the keyboard goes away, also until the menu of the row opens.
            long[] times = {50, 250, 1000};
            for (int i = 0; i < times.length; i++) {
                if (i > 0 && isTablet(scenario)) onView(allOf(withId(R.id.window_close), isDescendantOfA(withId(neighbours[i])))).perform(click());
                typeFilter(scenario, "walk");
                await(scenario, "the whole window above the keyboard", activity -> isInSight(activity.findViewById(R.id.window_symbol_tree)));
                // A touch on a match ends the typing, and the screen is as before.
                float[] match = new float[2];
                await(scenario, "the match below its folder", activity -> {
                    RecyclerView tree = activity.findViewById(R.id.window_symbol_tree).findViewById(R.id.tree);
                    View row = tree.getChildAt(1);
                    // Until the next layout the rows are still those from before the filter.
                    if (tree.hasPendingAdapterUpdates() || row == null || !hasLine(row, "walk")) return false;
                    place(row, tree.getWidth() / 2f, row.getHeight() / 2f, match);
                    return true;
                });
                hold(match, times[i]);
                if (i == 2) choose(scenario, R.string.show_in_decompile);
                awaitText(scenario, R.id.status_address, "00004358");
                awaitNoTyping(scenario, i == 2 ? R.id.window_decompile : R.id.window_symbol_tree);
                scenario.onActivity(activity -> activity.findViewById(R.id.window_symbol_tree).<TextView>findViewById(R.id.filter).setText(""));
                goTo(scenario, "update");
                awaitText(scenario, R.id.status_address, "00004300");
            }
        }
    }

    @Test public void aClosedWindowStaysClosedUntilTheMenuOpensIt() throws Exception {
        try (ActivityScenario<WorkspaceActivity> scenario = open(UPDATE, STORE)) {
            assumeTrue("A phone shows one window at a time", isTablet(scenario));
            command(scenario, R.string.menu_window, R.string.window_decompile);
            onView(allOf(withId(R.id.window_close), isDescendantOfA(withId(R.id.window_types)))).perform(click());
            onView(withId(R.id.window_types)).check(matches(not(isDisplayed())));
            await(scenario, "the keys in the window before it", activity -> activity.findViewById(R.id.window_decompile).isFocused());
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
            touchRow(scenario, "00004328", 1);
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

    /** True when the whole row of an address is on the screen. */
    private static boolean hasRow(WorkspaceActivity activity, String start) {
        RecyclerView list = activity.findViewById(R.id.list);
        if (list == null || !list.isShown()) return false;
        for (int i = 0; i < list.getChildCount(); i++) {
            View row = list.getChildAt(i);
            if (row.getTop() >= 0 && row.getBottom() <= list.getHeight() && hasLine(row, start)) return true;
        }
        return false;
    }

    /** Moves the Listing a few rows towards an address, as a finger does. In portrait it shows less than a function. */
    private static boolean scrollTowards(WorkspaceActivity activity, String address) {
        RecyclerView list = activity.findViewById(R.id.list);
        for (int i = 0; i < list.getChildCount(); i++) {
            String text = list.getChildAt(i) instanceof TextView row ? row.getText().toString() : "";
            if (!text.matches("(?s)[0-9a-f]{8}  .*")) continue;
            list.scrollBy(0, (text.substring(0, 8).compareTo(address) < 0 ? 1 : -1) * list.getHeight() / 3);
            break;
        }
        return false;
    }

    /** A row of the Listing is a text, and a row of the tabs is a group of them. */
    private static boolean hasLine(View view, String start) {
        if (view instanceof TextView text) return text.getText().toString().startsWith(start);
        if (view instanceof ViewGroup group) for (int i = 0; i < group.getChildCount(); i++) if (hasLine(group.getChildAt(i), start)) return true;
        return false;
    }

    /** What the user sees of a place: the address, the marks and the chosen word of the code, and how far each window is scrolled. */
    private static String picture(WorkspaceActivity activity) {
        StringBuilder found = new StringBuilder(shown(activity, R.id.status_address));
        TextView code = activity.findViewById(R.id.text);
        if (code.isShown()) {
            Spanned text = (Spanned) code.getText();
            for (BackgroundColorSpan span : text.getSpans(0, text.length(), BackgroundColorSpan.class))
                found.append(", ").append(text.getSpanStart(span)).append('-').append(text.getSpanEnd(span));
            found.append(", across ").append(((View) code.getParent()).getScrollX());
            found.append(", down ").append(activity.findViewById(R.id.window_decompile).findViewById(R.id.text_scroll).getScrollY());
        }
        RecyclerView list = activity.findViewById(R.id.list);
        if (list.isShown() && list.getChildCount() > 0 && list.getChildAt(0) instanceof TextView row) found.append(", ").append(row.getText()).append(" at ").append(row.getTop());
        return found.toString();
    }

    private static String picture(ActivityScenario<WorkspaceActivity> scenario) {
        String[] found = new String[1];
        scenario.onActivity(activity -> found[0] = picture(activity));
        return found[0];
    }

    private static void awaitPicture(ActivityScenario<WorkspaceActivity> scenario, String expected) throws InterruptedException {
        long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!expected.equals(picture(scenario)) && System.nanoTime() < limit) Thread.sleep(50);
        assertEquals(expected, picture(scenario));
    }

    /** Types into the filter of the Symbol Tree, after the keyboard of the screen has come up. Next to a real one it does not. */
    private static void typeFilter(ActivityScenario<WorkspaceActivity> scenario, String text) throws InterruptedException {
        ViewInteraction filter = onView(allOf(withId(R.id.filter), isDescendantOfA(withId(R.id.window_symbol_tree)))).perform(click());
        boolean[] keyboard = new boolean[1];
        for (int i = 0; i < 40 && !keyboard[0]; i++) {
            Thread.sleep(50);
            scenario.onActivity(activity -> keyboard[0] = hasKeyboard(activity));
        }
        Thread.sleep(500);
        filter.perform(replaceText(text));
    }

    private static boolean hasKeyboard(WorkspaceActivity activity) {
        return ViewCompat.getRootWindowInsets(activity.getWindow().getDecorView()).isVisible(WindowInsetsCompat.Type.ime());
    }

    /** The user has gone on from the filter to a window, the keyboard of the screen is gone, and everything is at its place again. */
    private static void awaitNoTyping(ActivityScenario<WorkspaceActivity> scenario, int window) throws InterruptedException {
        await(scenario, "the window without the keyboard", activity -> activity.findViewById(window).isFocused() && !hasKeyboard(activity)
                && activity.findViewById(R.id.root).getScrollY() == 0 && activity.findViewById(R.id.window_symbol_tree).getPaddingBottom() == 0);
    }

    /** True when no part of a window with its filter is off the screen or under the keyboard. */
    private static boolean isInSight(View window) {
        Rect sight = new Rect();
        window.getWindowVisibleDisplayFrame(sight);
        TextView filter = window.findViewById(R.id.filter);
        int[] top = new int[2], edge = new int[2];
        window.getLocationOnScreen(top);
        filter.getLocationOnScreen(edge);
        return filter.getHeight() > filter.getLineHeight() && top[1] >= sight.top && edge[1] + filter.getHeight() <= sight.bottom;
    }

    /** The rows of the Symbol Tree, with the folders that are open. */
    private static int rows(ActivityScenario<WorkspaceActivity> scenario) {
        int[] found = new int[1];
        scenario.onActivity(activity -> found[0] = activity.findViewById(R.id.window_symbol_tree).<RecyclerView>findViewById(R.id.tree).getAdapter().getItemCount());
        return found[0];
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

    private static void awaitView(Matcher<View> view) throws InterruptedException { awaitView(view, matches(isDisplayed())); }

    private static void awaitView(Matcher<View> view, ViewAssertion check) throws InterruptedException {
        long limit = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (true) {
            try {
                onView(view).inRoot(isDialog()).check(check);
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

    /** The row of an address, after it came to the screen. */
    private static ViewInteraction row(ActivityScenario<WorkspaceActivity> scenario, String address) throws InterruptedException {
        front(scenario, R.id.window_listing);
        await(scenario, "row " + address, activity -> hasRow(activity, address + "  ") || scrollTowards(activity, address));
        return onView(allOf(withText(startsWith(address + "  ")), isDescendantOfA(withId(R.id.window_listing))));
    }

    private void touchRow(ActivityScenario<WorkspaceActivity> scenario, String address, int times) throws InterruptedException {
        float[] place = new float[2];
        row(scenario, address).check((row, missing) -> {
            if (missing != null) throw missing;
            place(row, row.getWidth() / 2f, row.getHeight() / 2f, place);
        });
        touch(place, times);
    }

    private static void holdRow(ActivityScenario<WorkspaceActivity> scenario, String address) throws InterruptedException {
        row(scenario, address).perform(longClick());
    }

    /** Touches the first place of the Decompile window that shows a text. */
    private void touchCode(String text) {
        float[] place = new float[2];
        onView(withId(R.id.text)).check((view, missing) -> {
            TextView code = (TextView) view;
            Layout layout = code.getLayout();
            int at = code.getText().toString().indexOf(text);
            assertTrue(text, at >= 0);
            int line = layout.getLineForOffset(at);
            float x = code.getTotalPaddingLeft() + layout.getPrimaryHorizontal(at) + 4, y = code.getTotalPaddingTop() + (layout.getLineTop(line) + layout.getLineBottom(line)) / 2f;
            code.requestRectangleOnScreen(new Rect((int) x, (int) y - 1, (int) x + 1, (int) y + 1), true);
            place(code, x, y, place);
        });
        touch(place, 1);
    }

    private static void place(View view, float x, float y, float[] place) {
        int[] corner = new int[2];
        view.getLocationOnScreen(corner);
        place[0] = corner[0] + x;
        place[1] = corner[1] + y;
    }

    /**
     * Touches the screen as briefly as a finger does. The click of Espresso waits for a quiet moment before it lifts the
     * finger, and that can turn it into a long touch.
     */
    private void touch(float[] place, int times) {
        for (int i = 0; i < times; i++) hold(place, 50);
        instrumentation.waitForIdleSync();
    }

    private void hold(float[] place, long time) {
        long down = SystemClock.uptimeMillis();
        for (int action : new int[]{MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP}) {
            MotionEvent event = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action, place[0], place[1], 0);
            event.setSource(InputDevice.SOURCE_TOUCHSCREEN);
            assertTrue("The screen takes the touch", instrumentation.getUiAutomation().injectInputEvent(event, true));
            event.recycle();
            SystemClock.sleep(action == MotionEvent.ACTION_DOWN ? time : 50);
        }
    }

    private void key(int code, int meta) {
        long now = SystemClock.uptimeMillis();
        for (int action : new int[]{KeyEvent.ACTION_DOWN, KeyEvent.ACTION_UP}) instrumentation.sendKeySync(new KeyEvent(now, now, action, code, 0, meta));
        instrumentation.waitForIdleSync();
    }

    private void goTo(ActivityScenario<WorkspaceActivity> scenario, String place) throws InterruptedException {
        key(KeyEvent.KEYCODE_G, 0);
        awaitView(withText(label(scenario, R.string.menu_go_to)));
        onView(isAssignableFrom(EditText.class)).inRoot(isDialog()).perform(replaceText(place), pressImeActionButton());
        // The keyboard of the screen goes a moment after the dialog, and until then it takes a Back key for itself.
        Thread.sleep(500);
    }

    /** Chooses a command: from the menu bar of a tablet, or from the sheet of a phone. */
    private static void command(ActivityScenario<WorkspaceActivity> scenario, int menu, int command) throws InterruptedException {
        String name = label(scenario, menu);
        if (isTablet(scenario)) {
            // With a large font the menu bar is longer than the screen.
            onView(allOf(withText(name), isDescendantOfA(withId(R.id.menu_bar)))).perform(scrollTo(), click());
            choose(scenario, command);
            return;
        }
        onView(withId(R.id.project_actions)).perform(click());
        press(withText(startsWith(name + "  ")));
        press(withText(label(scenario, command)));
    }

    /** Touches a line of the menu that is open. With a keyboard the line has the key of its command as well. */
    private static void choose(ActivityScenario<WorkspaceActivity> scenario, int command) {
        String name = label(scenario, command);
        onData(new CustomTypeSafeMatcher<MenuItem>("the command " + name) {
            @Override protected boolean matchesSafely(MenuItem item) { return (item.getTitle() + "  ").startsWith(name + "  "); }
        }).inRoot(isPlatformPopup()).perform(click());
    }

    /** Presses a button of a sheet. The sheet slides in and can be longer than the screen, so a touch could miss it. */
    private static void press(Matcher<View> button) throws InterruptedException {
        awaitView(button, (view, missing) -> {
            if (missing != null) throw missing;
            assertTrue("The button is shown and answers", view.isShown() && view.performClick());
        });
    }
}
