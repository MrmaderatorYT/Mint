package com.ccs.mint.ui;

/** Cheap lower bound before mapping a new image while the old project remains live. */
final class MemoryAdmission {
    private MemoryAdmission() {}

    static boolean canOpen(long bytes, long available, long reserve, boolean lowMemory) {
        // Keep the system's low-memory reserve and allow for one resident input
        // and a working copy. Graph and parser budgets must still apply separately.
        if (lowMemory || bytes < 0 || reserve < 0 || available <= reserve) return false;
        return bytes <= (available - reserve) / 2;
    }
}
