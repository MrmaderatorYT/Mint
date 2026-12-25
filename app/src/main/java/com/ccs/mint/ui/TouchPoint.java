package com.ccs.mint.ui;

import android.os.SystemClock;
import android.view.MotionEvent;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

/** Where and when a list was touched last, for the menu that the touch opens and for a second touch right after it. */
final class TouchPoint extends RecyclerView.SimpleOnItemTouchListener {
    private float x, y;
    private long down;

    @Override
    public boolean onInterceptTouchEvent(@NonNull RecyclerView list, @NonNull MotionEvent event) {
        x = event.getRawX();
        y = event.getRawY();
        if (event.getActionMasked() == MotionEvent.ACTION_DOWN) down = event.getEventTime();
        return false;
    }

    /** When the finger that made this click came down, however late the click is handled. A key or a screen reader clicks now. */
    long clickTime() {
        long time = down == 0 ? SystemClock.uptimeMillis() : down;
        down = 0;
        return time;
    }

    /** The touch, or the middle of the row when a key, a mouse or a screen reader opened the menu. */
    @NonNull
    float[] on(@NonNull View row) {
        int[] corner = new int[2];
        row.getLocationOnScreen(corner);
        boolean touched = x >= corner[0] && x <= corner[0] + row.getWidth() && y >= corner[1] && y <= corner[1] + row.getHeight();
        return touched ? new float[]{x, y} : new float[]{corner[0] + row.getWidth() / 2f, corner[1] + row.getHeight() / 2f};
    }
}
