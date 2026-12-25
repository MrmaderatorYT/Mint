package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.ccs.mint.ui.LocationHistory.Place;

import org.junit.Test;

/** The places that Back and Forward of the Ghidra look return to. */
public final class LocationHistoryTest {
    private static Place at(long address) { return new Place(address, address, 1); }

    @Test public void addressZeroIsARealHistoryEntry() {
        LocationHistory history=new LocationHistory();history.push(at(0));history.push(at(4));
        assertTrue(history.canGoBack());assertEquals(at(0),history.back());history.push(at(0));
        assertFalse(history.canGoBack());assertTrue(history.canGoForward());assertEquals(at(4),history.forward());
    }
    @Test
    public void backAndForwardPreserveTargets() {
        LocationHistory history = new LocationHistory();
        history.push(at(0x1000));
        history.push(at(0x2000));
        history.push(at(0x3000));

        assertTrue(history.canGoBack());
        assertEquals(at(0x2000), history.back());
        assertEquals(at(0x1000), history.back());
        assertFalse(history.canGoBack());
        assertTrue(history.canGoForward());
        assertEquals(at(0x2000), history.forward());
        assertEquals(at(0x3000), history.forward());
    }

    @Test
    public void newTargetDropsForwardHistory() {
        LocationHistory history = new LocationHistory();
        history.push(at(1));
        history.push(at(2));
        history.back();
        history.push(at(3));
        assertFalse(history.canGoForward());
        assertEquals(at(3), history.current());
    }

    @Test
    public void renderingLastBackTargetDoesNotRecreateIt() {
        LocationHistory history = new LocationHistory();
        history.push(at(0x1000));
        history.push(at(0x2000));

        Place restored = history.back();
        assertFalse(history.canGoBack());

        // The browser renders a history destination through the path of a jump, which
        // calls push(). That render must not manufacture another Back entry.
        history.push(restored);
        assertFalse(history.canGoBack());
        assertTrue(history.canGoForward());
        assertEquals(at(0x1000), history.current());
    }

    @Test
    public void backReturnsToWhereTheCursorWasLeft() {
        LocationHistory history = new LocationHistory();
        history.push(at(0x1000));
        // Touches inside of a function move the cursor. They are not jumps of their own.
        history.move(new Place(0x1008, 0x1000, 1));
        history.move(new Place(0x1010, 0x1000, 1));
        assertFalse(history.canGoBack());

        history.push(new Place(0x2000, 0x2000, 1));
        assertEquals(new Place(0x1010, 0x1000, 1), history.back());
        assertFalse(history.canGoBack());
    }

    @Test
    public void anotherWindowAtTheSameAddressIsAnotherPlace() {
        LocationHistory history = new LocationHistory();
        history.push(new Place(0x1000, 0x1000, 1));
        history.push(new Place(0x1000, 0x1000, 3));
        assertTrue(history.canGoBack());
        assertEquals(1, history.back().pane());
    }

    @Test
    public void anotherProgramStartsWithoutHistory() {
        LocationHistory history = new LocationHistory();
        history.push(at(1));
        history.push(at(2));
        history.back();
        history.clear();
        assertFalse(history.canGoBack());
        assertFalse(history.canGoForward());
        assertNull(history.current());
    }
}
