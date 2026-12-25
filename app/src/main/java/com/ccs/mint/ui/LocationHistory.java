package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayDeque;
import java.util.Deque;

/** The places that the jumps of the user started from, for Back and Forward between several windows. */
final class LocationHistory<P> {
    private final Deque<P> back = new ArrayDeque<>();
    private final Deque<P> forward = new ArrayDeque<>();
    @Nullable private P kept;

    /** A jump leads away from {@code here}, and nothing is ahead of the new place. */
    void leave(@NonNull P here) {
        back.push(here);
        forward.clear();
    }

    /** The place that the last jump started from, or null. The user leaves {@code here}, which is ahead then. */
    @Nullable P back(@NonNull P here) { return go(back, forward, here); }
    @Nullable P forward(@NonNull P here) { return go(forward, back, here); }

    @Nullable
    private static <P> P go(Deque<P> from, Deque<P> to, P here) {
        if (from.isEmpty()) return null;
        to.push(here);
        return from.pop();
    }

    /** Remembers the place on the screen, for a screen that is made anew over the same program. */
    void keep(@NonNull P here) { kept = here; }
    @Nullable P kept() { return kept; }

    boolean canGoBack() { return !back.isEmpty(); }
    boolean canGoForward() { return !forward.isEmpty(); }

    void clear() {
        back.clear();
        forward.clear();
        kept = null;
    }
}
