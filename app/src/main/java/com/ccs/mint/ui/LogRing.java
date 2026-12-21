package com.ccs.mint.ui;

/**
 * The Log pane text, bounded.
 *
 * <p>A long session appends every open, warning and analysis note, and the pane used to be one
 * ever-growing string. The newest line is what a reporter copies, so the cap drops the oldest
 * whole lines first and only cuts mid-line when a single line is longer than the whole cap.
 * Dropped lines are counted rather than guessed, so the UI can say how much is gone.
 */
public final class LogRing {
    /** Default cap: enough for a few hundred analysis lines, small enough to stay cheap. */
    public static final int MAX_CHARS = 64 * 1024;

    private final StringBuilder text = new StringBuilder();
    private final int cap;
    private int droppedLines;

    public LogRing() {
        this(MAX_CHARS);
    }

    public LogRing(int cap) {
        if (cap < 1) throw new IllegalArgumentException("cap must be positive");
        this.cap = cap;
    }

    /**
     * Appends one entry, separated by a newline, then drops the oldest whole lines until the
     * result fits the cap.
     *
     * @return how many lines this call dropped
     */
    public int append(String entry) {
        if (entry == null || entry.isEmpty()) return 0;
        if (text.length() > 0) text.append('\n');
        text.append(entry);
        int dropped = 0;
        while (text.length() > cap) {
            int newline = text.indexOf("\n");
            if (newline < 0 || newline >= text.length() - 1) {
                // One entry longer than the cap: keep its tail and stop.
                text.delete(0, text.length() - cap);
                droppedLines += dropped + 1;
                return dropped + 1;
            }
            text.delete(0, newline + 1);
            dropped++;
        }
        droppedLines += dropped;
        return dropped;
    }

    public String text() {
        return text.toString();
    }

    public int length() {
        return text.length();
    }

    public int droppedLines() {
        return droppedLines;
    }

    public void clear() {
        text.setLength(0);
        droppedLines = 0;
    }
}
