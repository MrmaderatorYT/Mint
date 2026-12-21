package com.ccs.mint.ui;

import org.junit.Test;
import static org.junit.Assert.*;

/** SEC-07: the local Log pane is bounded and the newest lines are what survive. */
public final class LogRingTest {
    @Test public void keepsEverythingUnderTheCap() {
        LogRing ring = new LogRing(64);
        ring.append("first");
        ring.append("second");
        assertEquals("first\nsecond", ring.text());
        assertEquals(12, ring.length());
        assertEquals(0, ring.droppedLines());
    }

    @Test public void dropsTheOldestWholeLinesPastTheCap() {
        LogRing ring = new LogRing(40);
        for (int number = 1; number <= 20; number++) ring.append("line " + number);
        assertTrue("cap held", ring.length() <= 40);
        assertTrue(ring.text().endsWith("line 20"));
        assertTrue("newest line kept", ring.text().contains("line 20"));
        assertFalse("oldest line gone", ring.text().contains("line 1\n"));
        assertEquals(0, ring.text().indexOf("line "));
        assertTrue(ring.droppedLines() > 0);
    }

    @Test public void oneOversizedEntryKeepsItsTailAndStops() {
        LogRing ring = new LogRing(16);
        String huge = "x".repeat(100) + "TAIL";
        ring.append(huge);
        assertEquals(16, ring.length());
        assertTrue(ring.text().endsWith("TAIL"));
        assertEquals(1, ring.droppedLines());
    }

    @Test public void countsMatchTheLinesActuallyLost() {
        LogRing ring = new LogRing(30);
        for (int number = 1; number <= 10; number++) ring.append("line " + number);
        int kept = ring.text().split("\n").length;
        assertEquals(10 - kept, ring.droppedLines());
    }

    @Test public void clearResetsTextAndCounter() {
        LogRing ring = new LogRing(8);
        ring.append("aaaa");
        ring.append("bbbb");
        ring.clear();
        assertEquals("", ring.text());
        assertEquals(0, ring.droppedLines());
    }

    @Test public void rejectsAnEmptyCap() {
        for (int cap : new int[]{0, -1}) {
            try { new LogRing(cap); fail(Integer.toString(cap)); }
            catch (IllegalArgumentException expected) { }
        }
    }

    @Test public void ignoresNullAndEmptyEntries() {
        LogRing ring = new LogRing(16);
        ring.append(null);
        ring.append("");
        assertEquals("", ring.text());
        assertEquals(0, ring.droppedLines());
    }
}
