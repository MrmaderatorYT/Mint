package com.ccs.mint.ui.components;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Rect;
import android.util.AttributeSet;
import android.view.FocusFinder;
import android.view.LayoutInflater;
import android.view.MotionEvent;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.DrawableRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.core.view.ViewCompat;

import com.ccs.mint.R;
import com.google.android.material.color.MaterialColors;

/** A window of the workspace: a title bar with the window's own buttons, and the content below it. */
public final class ToolWindow extends LinearLayout {
    private final View header;
    private final TextView title;
    private final LinearLayout actions;
    private final ImageButton close;
    private final int quietColour, activeColour, quietText, activeText;
    @Nullable private Runnable touched, focused;
    private boolean open = true;
    private CharSequence name = "";

    public ToolWindow(@NonNull Context context, @Nullable AttributeSet attributes) {
        super(context, attributes);
        setOrientation(VERTICAL);
        LayoutInflater.from(context).inflate(R.layout.window_header, this, true);
        header = findViewById(R.id.window_header);
        title = findViewById(R.id.window_title);
        actions = findViewById(R.id.window_actions);
        close = findViewById(R.id.window_close);
        quietColour = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerHigh, Color.LTGRAY);
        activeColour = MaterialColors.getColor(this, com.google.android.material.R.attr.colorPrimaryContainer, Color.LTGRAY);
        quietText = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurfaceVariant, Color.DKGRAY);
        activeText = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnPrimaryContainer, Color.BLACK);
        // The window in use holds the focus itself, so that the arrow keys move the selection in it from the first
        // press on. Without a view that keeps the focus, Android spends that press on choosing a button.
        setFocusable(true);
        setFocusableInTouchMode(true);
        setDescendantFocusability(FOCUS_BEFORE_DESCENDANTS);
        setDefaultFocusHighlightEnabled(false);
        setActive(false);
    }

    void setName(@NonNull CharSequence value) {
        name = value;
        title.setText(value);
        ViewCompat.setAccessibilityPaneTitle(this, value);
    }

    @NonNull public CharSequence getName() { return name; }

    /** Shows what the window is about after its name, as in {@code Decompile: main}. */
    public void setSubject(@Nullable CharSequence subject) {
        title.setText(subject == null || subject.length() == 0 ? name : name + ": " + subject);
    }

    /** Tints the title bar of the window that the keys and the menus work on. */
    public void setActive(boolean active) {
        header.setBackgroundColor(active ? activeColour : quietColour);
        title.setTextColor(active ? activeText : quietText);
        ColorStateList tint = ColorStateList.valueOf(active ? activeText : quietText);
        for (int i = 0; i < actions.getChildCount(); i++) ((ImageButton) actions.getChildAt(i)).setImageTintList(tint);
        close.setImageTintList(tint);
    }

    /** Runs before a touch reaches the content. */
    public void setOnTouched(@Nullable Runnable action) { touched = action; }
    /** Runs when the window or something in it takes the keys. */
    public void setOnFocused(@Nullable Runnable action) { focused = action; }

    /** Without an action the window has no close button. */
    public void setOnClose(@Nullable Runnable action) {
        close.setVisibility(action == null ? GONE : VISIBLE);
        close.setOnClickListener(action == null ? null : view -> action.run());
    }

    @NonNull
    public ImageButton addAction(@DrawableRes int icon, @StringRes int label, @NonNull OnClickListener listener) {
        ImageButton button = (ImageButton) LayoutInflater.from(getContext()).inflate(R.layout.window_action, actions, false);
        button.setImageResource(icon);
        button.setImageTintList(close.getImageTintList());
        button.setContentDescription(getResources().getString(label));
        button.setTooltipText(getResources().getString(label));
        button.setOnClickListener(listener);
        actions.addView(button);
        return button;
    }

    /** Shows that a button of the title bar is switched on. */
    public void setChecked(@NonNull ImageButton button, boolean checked) {
        button.setSelected(checked);
        button.setBackgroundResource(checked ? R.drawable.window_action_on : android.R.color.transparent);
        ViewCompat.setStateDescription(button, getResources().getString(checked ? R.string.state_on : R.string.state_off));
    }

    public boolean isOpen() { return open; }
    void setOpen(boolean value) { open = value; }

    /** A screen reader reads the title and the rows, not the frame around them. */
    @Override
    public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
        super.onInitializeAccessibilityNodeInfo(info);
        info.setFocusable(false);
    }

    @Override
    public boolean onInterceptTouchEvent(MotionEvent event) {
        if (event.getActionMasked() == MotionEvent.ACTION_DOWN && touched != null) touched.run();
        return super.onInterceptTouchEvent(event);
    }

    @Override
    protected void onFocusChanged(boolean gained, int direction, @Nullable Rect from) {
        super.onFocusChanged(gained, direction, from);
        if (gained && focused != null) focused.run();
    }

    @Override
    public void requestChildFocus(View child, View holder) {
        super.requestChildFocus(child, holder);
        if (focused != null) focused.run();
    }

    /** The arrow keys go from the buttons and the filter to the content, and never to another window. Tab does that. */
    @Override
    public View focusSearch(View from, int direction) {
        if (direction == FOCUS_FORWARD || direction == FOCUS_BACKWARD) return super.focusSearch(from, direction);
        final View next = FocusFinder.getInstance().findNextFocus(this, from, direction);
        return next != null ? next : direction == FOCUS_UP || direction == FOCUS_DOWN ? this : null;
    }
}
