package com.ccs.mint.ui;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Bundle;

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
            R.string.window_symbol_tree, R.string.window_listing, R.string.pane_ir, R.string.window_decompile,
            R.string.window_graph, R.string.window_writes, R.string.window_call_trees, R.string.window_strings,
            R.string.window_console, R.string.window_program_trees, R.string.window_types, R.string.window_bookmarks};
    private static final int[] VIEWS = {
            R.id.window_symbol_tree, R.id.window_listing, R.id.window_ir, R.id.window_decompile,
            R.id.window_graph, R.id.window_writes, R.id.window_call_trees, R.id.window_strings,
            R.id.window_console, R.id.window_program_trees, R.id.window_types, R.id.window_bookmarks};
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
    /** Below this width the Listing and the Decompile window are too narrow side by side. */
    private static final int WIDE_DP = 840;
    private static final String CLOSED = "windows_closed", RATIO = "split_", STATE_FRONT = "windows_front";

    private final Activity activity;
    private final SharedPreferences preferences;
    private final ToolWindow[] windows = new ToolWindow[COUNT];
    private final DockLayout[] docks = new DockLayout[COUNT];
    private final boolean docked;
    private final Listener listener;
    private int active = Pane.DISASM;

    GhidraWindows(@NonNull Activity activity, @Nullable Bundle state, @NonNull Listener listener) {
        this.activity = activity;
        this.listener = listener;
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
        if (active == pane) for (int other : new int[]{Pane.DISASM, Pane.C, Pane.FUNCTIONS, Pane.LOG}) {
            if (!isShown(other)) continue;
            setActive(other);
            windows[other].requestFocus();
            break;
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
        final boolean other = pane != active;
        if (other) setActive(pane);
        // The filter of a tree and a text that can be selected keep the focus that they have.
        if (!windows[pane].hasFocus()) windows[pane].requestFocus();
        if (other) listener.onChanged();
    }

    private void setActive(int pane) {
        active = pane;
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
