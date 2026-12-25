package com.ccs.mint.ui.components;

import android.content.Context;
import android.util.AttributeSet;
import android.view.View;
import android.widget.LinearLayout;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.android.material.tabs.TabLayout;

import java.util.ArrayList;
import java.util.List;

/** A place of the workspace that shows one of its windows at a time, with a tab for each when there are several. */
public final class DockLayout extends LinearLayout {
    public interface Listener {
        /** {@code again} when the tab of the shown window was touched once more. */
        void onSelected(@NonNull ToolWindow window, boolean again);
    }

    private final List<ToolWindow> windows = new ArrayList<>();
    @Nullable private TabLayout tabs;
    @Nullable private ToolWindow current;
    @Nullable private Listener listener;
    private boolean building;

    public DockLayout(@NonNull Context context, @Nullable AttributeSet attributes) {
        super(context, attributes);
        setOrientation(VERTICAL);
    }

    /** In a narrow place some tabs are out of sight. The one of the shown window must not be, also after a change of the width. */
    @Override
    protected void onSizeChanged(int width, int height, int oldWidth, int oldHeight) {
        super.onSizeChanged(width, height, oldWidth, oldHeight);
        final TabLayout strip = tabs;
        if (strip != null && width != oldWidth) strip.post(() -> strip.setScrollPosition(Math.max(0, strip.getSelectedTabPosition()), 0, true));
    }

    @Override
    protected void onFinishInflate() {
        super.onFinishInflate();
        for (int i = 0; i < getChildCount(); i++) {
            View child = getChildAt(i);
            if (child instanceof ToolWindow window) windows.add(window);
            else if (child instanceof TabLayout strip) tabs = strip;
        }
        if (tabs != null) tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override public void onTabSelected(@NonNull TabLayout.Tab tab) { changed(tab, false); }
            @Override public void onTabUnselected(@NonNull TabLayout.Tab tab) {}
            // Touching the current tab reloads its window: the analysis under it can have changed.
            @Override public void onTabReselected(@NonNull TabLayout.Tab tab) { changed(tab, true); }
        });
        build();
    }

    private void changed(TabLayout.Tab tab, boolean again) {
        if (building || !(tab.getTag() instanceof ToolWindow window)) return;
        current = window;
        show();
        if (listener != null) listener.onSelected(window, again);
    }

    public void setListener(@Nullable Listener value) { listener = value; }
    @NonNull public List<ToolWindow> windows() { return windows; }
    @Nullable public ToolWindow current() { return current; }
    public boolean isClosed() { return current == null; }

    /** The tab of a window has the name of the window, which is set after the layout is built. */
    public void setName(@NonNull ToolWindow window, @NonNull CharSequence name) {
        window.setName(name);
        TabLayout.Tab tab = tabOf(window);
        if (tab != null) tab.setText(name);
    }

    @Nullable
    public TabLayout.Tab tabOf(@NonNull ToolWindow window) {
        for (int i = 0; tabs != null && i < tabs.getTabCount(); i++) {
            TabLayout.Tab tab = tabs.getTabAt(i);
            if (tab != null && tab.getTag() == window) return tab;
        }
        return null;
    }

    /** Brings a window to the front without telling the listener. */
    public void select(@NonNull ToolWindow window) {
        if (!window.isOpen()) setOpen(window, true);
        if (current == window) return;
        current = window;
        building = true;
        TabLayout.Tab tab = tabOf(window);
        if (tab != null) tab.select();
        building = false;
        show();
    }

    public void setOpen(@NonNull ToolWindow window, boolean open) {
        if (window.isOpen() == open) return;
        window.setOpen(open);
        build();
    }

    private void build() {
        building = true;
        if (tabs != null) tabs.removeAllTabs();
        int count = 0;
        ToolWindow first = null;
        for (ToolWindow window : windows) {
            if (!window.isOpen()) continue;
            ++count;
            if (first == null) first = window;
        }
        if (current == null || !current.isOpen()) current = first;
        if (tabs != null) {
            for (ToolWindow window : windows) {
                if (window.isOpen()) tabs.addTab(tabs.newTab().setTag(window).setText(window.getName()), window == current);
            }
            tabs.setVisibility(count > 1 ? VISIBLE : GONE);
        }
        building = false;
        show();
    }

    private void show() {
        for (ToolWindow window : windows) window.setVisibility(window == current ? VISIBLE : GONE);
    }
}
