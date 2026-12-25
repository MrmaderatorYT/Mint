package com.ccs.mint.ui;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Rect;
import android.os.Bundle;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;

import androidx.annotation.IdRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.ccs.mint.R;
import com.ccs.mint.ui.components.DockLayout;
import com.ccs.mint.ui.components.SplitLayout;
import com.ccs.mint.ui.components.ToolWindow;

import java.util.ArrayList;
import java.util.List;

/**
 * Where the windows are, which of them are open and which one is in front. The user's choice outlives the program.
 * On a small screen all windows share one place and none can be closed.
 */
final class GhidraWindows {
    interface Listener {
        /** The user brought a window to the front. {@code again} when it was there already, which asks to load it anew. */
        void onFront(int pane, boolean again);
        /** A window was closed or opened, or took the keys. */
        void onChanged();
    }

    /** The names of the windows and their views, by the numbers of {@link Pane}. */
    static final int[] TITLES = {
            R.string.window_symbol_tree, R.string.window_listing, R.string.window_ir, R.string.window_decompile,
            R.string.window_graph, R.string.window_writes, R.string.window_call_trees, R.string.window_strings,
            R.string.window_console, R.string.window_program_trees, R.string.window_types, R.string.window_bookmarks,
            R.string.window_memory_map};
    private static final int[] VIEWS = {
            R.id.window_symbol_tree, R.id.window_listing, R.id.window_ir, R.id.window_decompile,
            R.id.window_graph, R.id.window_writes, R.id.window_call_trees, R.id.window_strings,
            R.id.window_console, R.id.window_program_trees, R.id.window_types, R.id.window_bookmarks,
            R.id.window_memory_map};
    static final int COUNT = TITLES.length;

    static boolean valid(int pane) { return pane >= 0 && pane < COUNT; }

    /** A divider and the part that its first side gets, on a wide and on an upright screen. */
    private record Split(@IdRes int id, String name, float wide, float upright) {}

    private static final Split[] SPLITS = {
            new Split(R.id.content, "main", 0.74f, 0.80f),
            new Split(R.id.split_left, "left", 0.21f, 0.28f),
            new Split(R.id.split_programs, "programs", 0.22f, 0.20f),
            new Split(R.id.split_types, "types", 0.64f, 0.66f),
            new Split(R.id.split_code, "code", 0.50f, 0.52f)};
    /** Which window takes over from a closed one when the user has not been in any other. */
    private static final int[] SUCCESSORS = {Pane.DISASM, Pane.C, Pane.FUNCTIONS, Pane.LOG, Pane.SECTIONS, Pane.TYPES, Pane.BOOKMARKS,
            Pane.GRAPH, Pane.IR, Pane.WRITES, Pane.MEMORY, Pane.XREFS, Pane.STRINGS};
    /** Below this width the Listing and the Decompile window are too narrow side by side. */
    private static final int WIDE_DP = 840;
    private static final String CLOSED = "windows_closed", RATIO = "split_", STATE_FRONT = "windows_front";

    private final Activity activity;
    private final ViewGroup root;
    private final SharedPreferences preferences;
    private final ToolWindow[] windows = new ToolWindow[COUNT];
    private final DockLayout[] docks = new DockLayout[COUNT];
    private final boolean docked;
    private final Listener listener;
    private int active = Pane.DISASM;
    /** When each window was used last, counted by the changes from one to another. */
    private final int[] used = new int[COUNT];
    private int changes;
    /** The filter that the user types in. */
    @Nullable private EditText field;
    /** A finger is on the screen, and it came down outside of the filter in use. */
    private boolean touched, leaving;

    GhidraWindows(@NonNull Activity activity, @Nullable Bundle state, @NonNull Listener listener) {
        this.activity = activity;
        this.listener = listener;
        root = activity.findViewById(R.id.root);
        preferences = activity.getSharedPreferences("mint_ui", Context.MODE_PRIVATE);
        docked = activity.findViewById(R.id.split_left) != null;
        int closed = docked ? preferences.getInt(CLOSED, 0) : 0;
        for (int pane = 0; pane < COUNT; pane++) {
            final int number = pane;
            ToolWindow window = activity.findViewById(VIEWS[pane]);
            DockLayout dock = (DockLayout) window.getParent();
            windows[pane] = window;
            docks[pane] = dock;
            dock.setName(window, activity.getString(TITLES[pane]));
            window.setOnTouched(() -> activate(number));
            window.setOnFocused(() -> use(number));
            if (docked) window.setOnClose(() -> close(number));
            if ((closed >>> pane & 1) != 0) dock.setOpen(window, false);
        }
        ArrayList<Integer> front = state == null ? null : state.getIntegerArrayList(STATE_FRONT);
        if (front != null) for (int pane : front) if (valid(pane) && windows[pane].isOpen()) docks[pane].select(windows[pane]);
        for (DockLayout dock : docks) dock.setListener((window, again) -> {
            int pane = paneOf(window);
            activate(pane);
            listener.onFront(pane, again);
        });
        if (docked) arrange();
        setActive(active);
        final ViewTreeObserver screen = activity.getWindow().getDecorView().getViewTreeObserver();
        screen.addOnGlobalFocusChangeListener((before, now) -> {
            settle();
            // A button that had the keys can go away, and Android gives them to the first one of the screen then, which
            // closes the program.
            if (before == null && now != null && !now.isInTouchMode() && !windows[active].hasFocus()) now.post(() -> { if (now.isFocused()) focus(); });
        });
        screen.addOnGlobalLayoutListener(this::settle);
    }

    void onTouchDown(@NonNull MotionEvent event) {
        final Rect place = new Rect();
        leaving = field != null && !(field.getGlobalVisibleRect(place) && place.contains((int) event.getX(), (int) event.getY()));
        touched = true;
    }

    /** A touch outside of the filter in use ends the typing in it, so that the keys of the menus work again. */
    void onTouchUp() {
        touched = false;
        if (leaving && field.isFocused()) focus();
        leaving = false;
        settle();
    }

    /**
     * Brings the screen in line with the filter in use, or with the end of the typing. That waits for the end of a touch, or
     * the rows would move away from under the finger.
     */
    private void settle() {
        if (touched) return;
        final View focused = root.findFocus();
        // Android would leave its keyboard over the windows when the user goes on from the filter.
        if (field != null && !(focused instanceof EditText))
            activity.getSystemService(InputMethodManager.class).hideSoftInputFromWindow(root.getWindowToken(), 0);
        field = focused instanceof EditText ? (EditText) focused : null;
        fitAboveKeyboard();
    }

    /**
     * Moves the workspace up until the window with the filter in use is above the keyboard. A window that is taller than
     * the rest of the screen gets as low as that, or the first rows of its list would go off the upper edge. Android would
     * move everything as well, but into the status bar and without a look at the window.
     */
    private void fitAboveKeyboard() {
        final Rect visible = new Rect();
        if (field != null) root.getWindowVisibleDisplayFrame(visible);
        final int[] corner = new int[2];
        root.getLocationOnScreen(corner);
        int up = 0;
        for (ToolWindow window : windows) {
            final boolean typing = field != null && window.isShown() && window.findFocus() == field;
            final int cut = typing ? Math.max(0, window.getHeight() - visible.height()) : 0;
            if (window.getPaddingBottom() != cut) window.setPadding(0, 0, 0, cut);
            if (!typing) continue;
            final Rect place = new Rect(0, 0, window.getWidth(), window.getHeight() - cut);
            root.offsetDescendantRectToMyCoords(window, place);
            up = Math.max(0, corner[1] + place.bottom - visible.bottom);
        }
        root.scrollTo(0, up);
    }

    private void arrange() {
        Configuration screen = activity.getResources().getConfiguration();
        boolean wide = screen.screenWidthDp >= WIDE_DP;
        for (Split split : SPLITS) {
            SplitLayout view = activity.findViewById(split.id);
            String key = RATIO + split.name + (wide ? "_wide" : "_upright");
            if (split.id == R.id.split_code) view.setVertical(!wide);
            view.setRatio(preferences.getFloat(key, wide ? split.wide : split.upright));
            view.setListener((moved, ratio) -> preferences.edit().putFloat(key, ratio).apply());
        }
    }

    void save(@NonNull Bundle out) {
        ArrayList<Integer> front = new ArrayList<>();
        for (int pane = 0; pane < COUNT; pane++) if (isShown(pane)) front.add(pane);
        out.putIntegerArrayList(STATE_FRONT, front);
    }

    /** True when several windows are on the screen at once. */
    boolean isDocked() { return docked; }
    @NonNull ToolWindow window(int pane) { return windows[pane]; }
    int active() { return active; }

    private int paneOf(ToolWindow window) {
        for (int pane = 0; pane < COUNT; pane++) if (windows[pane] == window) return pane;
        throw new IllegalArgumentException("not a window of the workspace");
    }

    /** Open and in front of the other windows in its place. */
    boolean isShown(int pane) { return windows[pane].isOpen() && docks[pane].current() == windows[pane]; }

    /** Opens a window, brings it to the front and gives it the keys. */
    void select(int pane) {
        boolean opened = !windows[pane].isOpen();
        docks[pane].select(windows[pane]);
        if (opened) remember();
        activate(pane);
    }

    private void close(int pane) {
        docks[pane].setOpen(windows[pane], false);
        remember();
        if (active == pane) {
            int next = pane;
            for (int other : SUCCESSORS) if (isShown(other) && (next == pane || used[other] > used[next])) next = other;
            if (next != pane) activate(next);
        }
        // The window behind the closed one is on the screen now.
        ToolWindow behind = docks[pane].current();
        if (behind != null) listener.onFront(paneOf(behind), false);
        listener.onChanged();
    }

    private void remember() {
        int closed = 0;
        for (int pane = 0; pane < COUNT; pane++) if (!windows[pane].isOpen()) closed |= 1 << pane;
        preferences.edit().putInt(CLOSED, closed).apply();
    }

    /** Gives the keys to the window in use, when something outside of the windows or a field in one of them had them. */
    void focus() { windows[active].requestFocus(); }

    private void activate(int pane) {
        // The filter of a tree and a text that can be selected keep the focus that they have.
        if (!windows[pane].hasFocus()) windows[pane].requestFocus();
        use(pane);
    }

    /** The keys and the menus work on this window from now on, however the focus came to it. */
    private void use(int pane) {
        if (pane == active) return;
        setActive(pane);
        listener.onChanged();
    }

    private void setActive(int pane) {
        active = pane;
        used[pane] = ++changes;
        // A window that is alone on the screen needs no sign that it is the current one.
        for (int each = 0; each < COUNT; each++) windows[each].setActive(docked && each == pane);
    }

    /** Opens every window and gives the dividers their first places. */
    void reset() {
        if (!docked) return;
        SharedPreferences.Editor edit = preferences.edit().remove(CLOSED);
        for (String key : List.copyOf(preferences.getAll().keySet())) if (key.startsWith(RATIO)) edit.remove(key);
        edit.apply();
        for (int pane = 0; pane < COUNT; pane++) docks[pane].setOpen(windows[pane], true);
        for (int pane : new int[]{Pane.SECTIONS, Pane.FUNCTIONS, Pane.TYPES, Pane.LOG, Pane.C, Pane.DISASM}) docks[pane].select(windows[pane]);
        arrange();
        setActive(Pane.DISASM);
        windows[Pane.DISASM].requestFocus();
        for (int pane = 0; pane < COUNT; pane++) if (isShown(pane)) listener.onFront(pane, false);
        listener.onChanged();
    }
}
