package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayDeque;
import java.util.Deque;

/** The places that the jumps of the user started from, for Back and Forward between several windows. */
final class LocationHistory {
    /** An address, the entry of the function that it was read in or -1, and the window. */
    record Place(long address, long function, int pane) {}

    private final Deque<Place> back = new ArrayDeque<>();
    private final Deque<Place> forward = new ArrayDeque<>();
    @Nullable private Place current;

    /** The cursor moved without a jump. Back returns to it, not to where the last jump ended. */
    void move(@NonNull Place place) { current = place; }

    void push(@NonNull Place place) {
        // Going Back renders the restored place through the same path as a jump. The
        // current place again must stay a no-op, or the last entry recreates itself.
        if (place.equals(current)) return;
        if (current != null) back.push(current);
        current = place;
        forward.clear();
    }

    @Nullable
    Place back() {
        if (back.isEmpty()) return current;
        forward.push(current);
        current = back.pop();
        return current;
    }

    @Nullable
    Place forward() {
        if (forward.isEmpty()) return current;
        back.push(current);
        current = forward.pop();
        return current;
    }

    @Nullable Place current() { return current; }
    boolean canGoBack() { return !back.isEmpty(); }
    boolean canGoForward() { return !forward.isEmpty(); }
    void clear() { back.clear(); forward.clear(); current = null; }
}
