package com.ccs.mint.ui.components;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Random;

/** The way of an edge past nodes and other edges in the graph of the Ghidra look. */
public final class FreeLaneTest {
    private static float find(float start, int side, float... taken) {
        FreeLane lane = new FreeLane(start, side);
        for (int i = 0; i < taken.length; i += 2) lane.take(taken[i], taken[i + 1]);
        return lane.find();
    }

    @Test public void aFreeLineStaysWhereItIs() {
        assertEquals(5, find(5, 1), 0);
        assertEquals(5, find(5, 1, 6, 9, 1, 4), 0);
        assertEquals(5, find(5, -1, 6, 9, 1, 4), 0);
        // The edge of a taken place is free, or two lines could never lie side by side.
        assertEquals(5, find(5, 1, 5, 9), 0);
        assertEquals(5, find(5, -1, 1, 5), 0);
    }

    @Test public void theNearestFreeLineIsFoundOnBothSides() {
        final float[] taken = {20, 30, 0, 10, 9, 21, 40, 50};
        assertEquals(30, find(5, 1, taken), 0);
        assertEquals(0, find(25, -1, taken), 0);
        assertEquals(35, find(35, 1, taken), 0);
    }

    /** On a screen with 356 dpi the step next to a line was rounded back into the taken place, and the search never ended. */
    @Test(timeout = 10_000) public void roundingDoesNotKeepTheSearchAlive() {
        for (int dpi : new int[]{120, 160, 213, 240, 272, 288, 320, 344, 354, 356, 372, 420, 480, 560, 640}) {
            final float apart = 6 * (dpi / 160f);
            final Random random = new Random(dpi);
            for (int round = 0; round < 2_000; ++round) {
                final float first = 1004.15f + random.nextFloat() * 4_000;
                final FreeLane right = new FreeLane(first, 1), left = new FreeLane(first + 11 * apart, -1);
                for (int i = 0; i < 12; ++i) for (FreeLane lane : new FreeLane[]{right, left}) lane.take(first + i * apart - apart, first + i * apart + apart);
                assertTrue(right.find() >= first + 10 * apart);
                assertTrue(left.find() <= first + apart);
            }
        }
    }

    @Test public void theResultIsFreeAndNothingNearerIs() {
        final Random random = new Random(7);
        for (int round = 0; round < 5_000; ++round) {
            // Whole numbers have no rounding, so every place can be tried.
            final int[][] spans = new int[random.nextInt(12)][];
            final int start = random.nextInt(75), side = random.nextBoolean() ? 1 : -1;
            final FreeLane lane = new FreeLane(start, side);
            for (int i = 0; i < spans.length; ++i) {
                final int left = random.nextInt(60);
                spans[i] = new int[]{left, left + 1 + random.nextInt(15)};
                lane.take(spans[i][0], spans[i][1]);
            }
            int nearest = start;
            while (isTaken(spans, nearest)) nearest += side;
            assertEquals(nearest, lane.find(), 0);
        }
    }

    private static boolean isTaken(int[][] spans, int x) {
        for (int[] span : spans) if (x > span[0] && x < span[1]) return true;
        return false;
    }
}
