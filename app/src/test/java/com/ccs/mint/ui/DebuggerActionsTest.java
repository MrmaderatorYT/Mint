package com.ccs.mint.ui;

import com.ccs.mint.R;
import org.junit.Test;
import static org.junit.Assert.*;

public class DebuggerActionsTest {
    @Test public void disconnectedAndExitedOfferNoTargetActions() {
        for (int i = 2; i < 19; ++i) {
            assertEquals(R.string.debug_needs_connection, new DebuggerActions("").disabledReason(i));
            if (i != 11) assertNotEquals(0, new DebuggerActions("connected").disabledReason(i));
        }
    }

    @Test public void attachedStateAndMappingGateIndividualActions() {
        var adapter = new DebuggerActions("connected attach");
        assertEquals(0, adapter.disabledReason(2));
        assertNotEquals(0, adapter.disabledReason(3));
        var stopped = new DebuggerActions("connected stopped stack read");
        assertEquals(0, stopped.disabledReason(13));
        assertEquals(R.string.debug_needs_map, stopped.disabledReason(4));
        assertEquals(R.string.debug_not_advertised, stopped.disabledReason(5));
        assertEquals(R.string.debug_not_advertised, stopped.disabledReason(7));
        assertEquals(R.string.debug_not_advertised, stopped.disabledReason(14));
        var rsp = new DebuggerActions("connected stopped select-thread mapped step layout read breakpoints");
        assertEquals(R.string.debug_needs_thread, rsp.disabledReason(3));
        assertEquals(0, rsp.disabledReason(12));
        assertEquals(0, rsp.disabledReason(4));
        assertEquals(0, rsp.disabledReason(5));
        assertNotEquals(0, rsp.disabledReason(13));
        var running = new DebuggerActions("connected running wait");
        assertEquals(0, running.disabledReason(9));
        assertEquals(0, running.disabledReason(10));
        assertNotEquals(0, running.disabledReason(4));
    }
}
