package com.ccs.mint.ui;

import org.junit.Test;
import static org.junit.Assert.*;

public final class MemoryAdmissionTest {
    @Test public void reserveAndLowMemoryStateVetoEvenSmallRequests() {
        assertTrue(MemoryAdmission.canOpen(10, 30, 10, false));
        assertFalse(MemoryAdmission.canOpen(11, 30, 10, false));
        assertFalse(MemoryAdmission.canOpen(0, 10, 10, false));
        assertFalse(MemoryAdmission.canOpen(1, 1000, 10, true));
    }

    @Test public void inputSizeCannotWrapTheEstimate() {
        assertFalse(MemoryAdmission.canOpen(Long.MAX_VALUE, Long.MAX_VALUE, 0, false));
        assertFalse(MemoryAdmission.canOpen(-1, 30, 10, false));
        assertFalse(MemoryAdmission.canOpen(1, Long.MAX_VALUE, -1, false));
    }
}
