package com.ccs.mint.ui;

import android.os.Bundle;
import android.view.KeyEvent;
import android.view.KeyboardShortcutGroup;
import android.view.MotionEvent;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.ccs.mint.core.MintSession;

import java.util.List;

/**
 * One look of the workspace: how the open program is shown and moved through. The files, the edits, the scripts and
 * their dialogs are the same in every look and belong to {@link WorkspaceActivity}. {@link WorkspaceLook} says which
 * look is on the screen.
 */
interface WorkspaceScreen {
    long NO_FUNCTION = -1;

    /** Another program takes the place of the one on the screen. {@link #open} follows. */
    default void replaced() {}
    void open(@NonNull MintSession session, @NonNull String name);

    /**
     * An action starts, and it reports in the same line as the loads of the screen. When it {@code edits} the
     * program, what is being loaded now would be out of date. {@link #reload} or {@link #resume} follows.
     */
    void suspend(boolean edits);
    /** The program has changed, so its functions are read again, and then everything on the screen. */
    void reload();
    /** The edit failed and the program is as it was. */
    default void resume() {}

    /** The address that the actions work on. */
    long address();
    /** The entry of the current function, or {@link #NO_FUNCTION}. */
    long function();
    /** The entry of the current function, or the address itself outside of one. */
    default long functionOrAddress() { return function() == NO_FUNCTION ? address() : function(); }

    void goTo(long address);
    /** Goes to an address and shows its function in a view. */
    void goTo(long address, int pane);
    void show(int pane);
    /** Shows a view of the whole program instead of one function. */
    void showProgram(int pane);
    /** Returns to the place before. False when there is none, and the program can be left. */
    boolean back();

    void log(@Nullable String message);
    /**
     * Says in the log what Mint can do with the program that has just been opened. {@code details} has the exact words
     * of the support matrix, and {@code cell} is its row for the file, or null when it has none.
     */
    default void logSupport(@NonNull String line, @NonNull String details, @Nullable SupportMatrix.Row cell) { log(line + "\n" + details); }
    /** Called when something else is running or available than before. {@code working} includes an opening. */
    void update(boolean opening, boolean working);
    /** True while a view is being loaded beside the actions that the activity counts itself. */
    default boolean isBusy() { return false; }

    default void save(@NonNull Bundle out) {}
    default void destroy() {}

    /** True when the key was one of this look. */
    default boolean onKey(@NonNull KeyEvent event) { return false; }
    /** Before the views get a new touch. */
    default void onTouchDown(@NonNull MotionEvent event) {}
    /** After the views got the end of a touch. */
    default void onTouchUp() {}
    default void listShortcuts(@NonNull List<KeyboardShortcutGroup> groups) {}
}
