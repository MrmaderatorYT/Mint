package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** The places that Back and Forward of the Ghidra look return to. */
public final class LocationHistoryTest {
    @Test
    public void backAndForwardReturnToEveryPlace() {
        LocationHistory<String> history = new LocationHistory<>();
        history.leave("a");
        history.leave("b");

        assertTrue(history.canGoBack());
        assertEquals("b", history.back("c"));
        assertEquals("a", history.back("b"));
        assertFalse(history.canGoBack());
        assertTrue(history.canGoForward());
        assertEquals("b", history.forward("a"));
        assertEquals("c", history.forward("b"));
        assertFalse(history.canGoForward());
    }

    @Test
    public void aPlaceIsRememberedAsItWasLeft() {
        LocationHistory<String> history = new LocationHistory<>();
        history.leave("a, scrolled to line 40");
        // The user moves on in the new place before going back, and once more in the old one before going forward.
        assertEquals("a, scrolled to line 40", history.back("b, line 7"));
        assertEquals("b, line 7", history.forward("a, line 12"));
        assertEquals("a, line 12", history.back("b, line 7"));
    }

    @Test
    public void aNewJumpDropsWhatWasAhead() {
        LocationHistory<String> history = new LocationHistory<>();
        history.leave("a");
        history.back("b");
        history.leave("a");
        assertFalse(history.canGoForward());
        assertEquals("a", history.back("c"));
    }

    @Test
    public void nothingIsLostWithoutAPlaceToGoTo() {
        LocationHistory<String> history = new LocationHistory<>();
        assertNull(history.back("a"));
        assertNull(history.forward("a"));
        assertFalse(history.canGoBack());
        assertFalse(history.canGoForward());
    }

    @Test
    public void anotherProgramStartsWithoutHistory() {
        LocationHistory<String> history = new LocationHistory<>();
        history.leave("a");
        history.leave("b");
        history.back("c");
        history.keep("b");
        assertEquals("b", history.kept());
        history.clear();
        assertFalse(history.canGoBack());
        assertFalse(history.canGoForward());
        assertNull(history.kept());
    }
}
