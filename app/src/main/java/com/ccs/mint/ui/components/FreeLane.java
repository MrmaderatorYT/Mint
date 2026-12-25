package com.ccs.mint.ui.components;

import java.util.PriorityQueue;

/** Finds the way of an edge past the nodes and the other edges between its ends: the nearest free x on one side of a place. */
final class FreeLane {
    private record Span(float left, float right) {}

    private final float start;
    private final boolean left;
    private final PriorityQueue<Span> ahead;

    /** With a negative {@code side} the line moves to the left, otherwise to the right. */
    FreeLane(float start, int side) {
        this.start = start;
        left = side < 0;
        ahead = new PriorityQueue<>(left ? (a, b) -> Float.compare(b.right, a.right) : (a, b) -> Float.compare(a.left, b.left));
    }

    /** Between these two no vertical line can go. The ends themselves are free. */
    void take(float from, float to) { if (left ? from < start : to > start) ahead.add(new Span(from, to)); }

    float find() {
        float x = start;
        // The line only ever moves away, so in the order in which it meets them each one needs a single look.
        for (Span next = ahead.poll(); next != null && (left ? next.right > x : next.left < x); next = ahead.poll())
            x = left ? Math.min(x, next.left) : Math.max(x, next.right);
        return x;
    }
}
