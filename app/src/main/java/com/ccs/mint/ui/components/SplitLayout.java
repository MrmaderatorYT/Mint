package com.ccs.mint.ui.components;

import android.content.Context;
import android.content.res.TypedArray;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.util.AttributeSet;
import android.view.MotionEvent;
import android.view.PointerIcon;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.android.material.color.MaterialColors;

/** Two views with a divider between them that can be dragged. When one of them is gone, the other takes its place. */
public final class SplitLayout extends ViewGroup {
    public interface Listener { void onMoved(@NonNull SplitLayout split, float ratio); }

    /** The visible line, and how far beside it a finger still takes it, in dp. */
    private static final int LINE = 8, REACH = 8, SMALLEST = 96;

    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final float density;
    private final int lineColour, gripColour, heldColour;
    private boolean vertical;
    private float ratio = 0.5f;
    private boolean held;
    private float grabbedAt;
    @Nullable private Listener listener;

    public SplitLayout(@NonNull Context context, @Nullable AttributeSet attributes) {
        super(context, attributes);
        TypedArray values = context.obtainStyledAttributes(attributes, new int[]{android.R.attr.orientation});
        vertical = values.getInt(0, 0) == 1;
        values.recycle();
        density = getResources().getDisplayMetrics().density;
        lineColour = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerHighest, Color.LTGRAY);
        gripColour = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOutline, Color.GRAY);
        heldColour = MaterialColors.getColor(this, androidx.appcompat.R.attr.colorPrimary, Color.GRAY);
        setWillNotDraw(false);
    }

    public void setVertical(boolean value) {
        vertical = value;
        requestLayout();
    }

    /** The part of the place that the first view gets. */
    public void setRatio(float value) {
        ratio = value;
        requestLayout();
    }

    public void setListener(@Nullable Listener value) { listener = value; }

    /** Keeps both sides usable: neither is smaller than {@code smallest} while there is room for that. */
    public static int firstSize(int available, float ratio, int smallest) {
        int least = Math.min(smallest, available / 2);
        return Math.max(least, Math.min(available - least, Math.round(available * ratio)));
    }

    /** False for a group whose windows are all closed, which must not leave an empty place. */
    static boolean isShown(@Nullable View view) {
        if (view == null || view.getVisibility() == GONE) return false;
        if (view instanceof SplitLayout split) return isShown(split.getChildAt(0)) || isShown(split.getChildAt(1));
        return !(view instanceof DockLayout dock) || !dock.isClosed();
    }

    private boolean isSplit() { return isShown(getChildAt(0)) && isShown(getChildAt(1)); }
    private int line() { return Math.round(LINE * density); }
    private int length() { return vertical ? getHeight() : getWidth(); }
    private int edge(int length) { return firstSize(length - line(), ratio, Math.round(SMALLEST * density)); }

    @Override
    protected void onMeasure(int widthSpec, int heightSpec) {
        int width = MeasureSpec.getSize(widthSpec), height = MeasureSpec.getSize(heightSpec);
        setMeasuredDimension(width, height);
        boolean split = isSplit();
        int first = split ? edge(vertical ? height : width) : 0;
        for (int i = 0; i < getChildCount(); i++) {
            if (!isShown(getChildAt(i))) continue;
            int size = !split ? (vertical ? height : width) : i == 0 ? first : (vertical ? height : width) - first - line();
            getChildAt(i).measure(MeasureSpec.makeMeasureSpec(vertical ? width : Math.max(0, size), MeasureSpec.EXACTLY),
                    MeasureSpec.makeMeasureSpec(vertical ? Math.max(0, size) : height, MeasureSpec.EXACTLY));
        }
    }

    @Override
    protected void onLayout(boolean changed, int left, int top, int right, int bottom) {
        int width = right - left, height = bottom - top;
        boolean split = isSplit();
        int second = split ? edge(vertical ? height : width) + line() : 0;
        for (int i = 0; i < getChildCount(); i++) {
            View child = getChildAt(i);
            if (!isShown(child)) child.layout(0, 0, 0, 0);
            else if (i == 0 || !split) child.layout(0, 0, child.getMeasuredWidth(), child.getMeasuredHeight());
            else if (vertical) child.layout(0, second, width, height);
            else child.layout(second, 0, width, height);
        }
        invalidate();  // The line moves with the sizes of the children, or goes with one of them.
    }

    @Override
    protected void onDraw(@NonNull Canvas canvas) {
        if (!isSplit()) return;
        int edge = edge(length()), line = line();
        paint.setColor(lineColour);
        if (vertical) canvas.drawRect(0, edge, getWidth(), edge + line, paint);
        else canvas.drawRect(edge, 0, edge + line, getHeight(), paint);
        paint.setColor(held ? heldColour : gripColour);
        float middle = edge + line / 2f, half = 14 * density, thick = 1.5f * density;
        if (vertical) canvas.drawRoundRect(getWidth() / 2f - half, middle - thick, getWidth() / 2f + half, middle + thick, thick, thick, paint);
        else canvas.drawRoundRect(middle - thick, getHeight() / 2f - half, middle + thick, getHeight() / 2f + half, thick, thick, paint);
    }

    private boolean isOnLine(MotionEvent event) {
        if (!isSplit()) return false;
        float at = (vertical ? event.getY() : event.getX()) - edge(length());
        return at >= -REACH * density && at <= line() + REACH * density;
    }

    @Override
    public boolean onInterceptTouchEvent(MotionEvent event) {
        return event.getActionMasked() == MotionEvent.ACTION_DOWN && isOnLine(event);
    }

    @Override
    @SuppressWarnings("ClickableViewAccessibility")  // Only drags. The Window menu restores the sizes.
    public boolean onTouchEvent(MotionEvent event) {
        float at = vertical ? event.getY() : event.getX();
        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN -> {
                if (!isOnLine(event)) return false;
                held = true;
                grabbedAt = at - edge(length());
                getParent().requestDisallowInterceptTouchEvent(true);
                invalidate();
            }
            case MotionEvent.ACTION_MOVE -> {
                if (!held) return false;
                int available = length() - line();
                if (available > 0) setRatio(firstSize(available, (at - grabbedAt) / available, Math.round(SMALLEST * density)) / (float) available);
            }
            case MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                if (held && listener != null) listener.onMoved(this, ratio);
                held = false;
                invalidate();
            }
            default -> { }
        }
        return true;
    }

    @Override
    public PointerIcon onResolvePointerIcon(MotionEvent event, int pointer) {
        if (isOnLine(event)) return PointerIcon.getSystemIcon(getContext(), vertical ? PointerIcon.TYPE_VERTICAL_DOUBLE_ARROW : PointerIcon.TYPE_HORIZONTAL_DOUBLE_ARROW);
        return super.onResolvePointerIcon(event, pointer);
    }
}
