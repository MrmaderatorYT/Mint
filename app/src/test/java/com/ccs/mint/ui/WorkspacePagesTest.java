package com.ccs.mint.ui;

import org.junit.Test;

import java.util.List;

import static com.ccs.mint.ui.WorkspacePages.*;
import static org.junit.Assert.*;

public final class WorkspacePagesTest {
    @Test public void listingLooksAheadWithinUnsignedFunctionRangeOnly() {
        long[] address = new long[LISTING_ROWS + 1];
        // Cross the signed boundary and a gap in the mapping at the page break.
        for (int i = 0; i < LISTING_ROWS; i++) address[i] = Long.MAX_VALUE - 20 + i * 4L;
        address[LISTING_ROWS] = Long.MIN_VALUE + 0x8000;
        long next = address[LISTING_ROWS];
        assertEquals(new Listing(LISTING_ROWS, next), listing(address, address.length, -1));
        assertEquals(new Listing(LISTING_ROWS, null), listing(address, LISTING_ROWS, -1));
        assertEquals(new Listing(LISTING_ROWS, null), listing(address, address.length, next));
        assertEquals(new Listing(2, null), listing(address, address.length, address[2]));
        assertEquals(new Listing(0, null), listing(address, address.length, address[0]));
        assertEquals(new Listing(1, null), listing(new long[]{next}, 1, next + 1));
        address[LISTING_ROWS] = address[LISTING_ROWS - 1];
        assertThrows(IllegalArgumentException.class, () -> listing(address, address.length, -1));
    }

    @Test public void callPagesAreDisjointRoundTripAndDropOnlyOffPageLinks() {
        int count = 13 * GRAPH_NODES + 1;
        StringBuilder report = new StringBuilder();
        for (int i = 0; i < count; i++) report.append(i).append(' ').append(100L * i)
                .append(' ').append((i + 1) % count).append('\n');
        String text = report.toString();
        int seen = 0;
        for (int p = 0; seen < count; p++) {
            Graph page = graph(text, false, p, null);
            assertEquals(count, page.total());
            assertEquals(seen, page.first());
            assertEquals(Math.min(count - seen, GRAPH_NODES), page.rows().size());
            assertEquals(1, page.omittedEdges());
            for (Row row : page.rows()) {
                assertEquals(seen, row.id());
                assertEquals(100L * seen, row.start());
                ++seen;
                if (seen == page.first() + page.rows().size()) assertTrue(row.successors().isEmpty());
                else assertEquals(List.of(seen), row.successors());
            }
        }
        assertEquals(count, seen);
        assertEquals(graph(text, false, 13, null), graph(text, false, 14, null));
    }

    @Test public void cfgFocusSelectsTheCorrectPageWithSparseIdsAndOverlappingBlocks() {
        StringBuilder report = new StringBuilder();
        for (int i = 0; i < GRAPH_NODES; ++i)
            report.append(i).append(' ').append(i).append(' ').append(i + 1).append('\n');
        long start = Long.MIN_VALUE + 12;
        String hi = Long.toUnsignedString(start), end = Long.toUnsignedString(start + 4);
        report.append("702 ").append(hi).append(' ').append(end).append(" 800 0\n")
                .append("800 ").append(hi).append(' ').append(end).append(" 702");
        Graph page = graph(report.toString(), true, 0, start + 3);
        assertEquals(GRAPH_NODES, page.first());
        assertEquals(List.of(702, 800), page.matches());
        assertEquals(List.of(new Row(702, start, start + 4, List.of(800)),
                new Row(800, start, start + 4, List.of(702))), page.rows());
        assertEquals(1, page.omittedEdges());
        Graph miss = graph(report.toString(), true, 0, start + 4);
        assertEquals(0, miss.first());
        assertTrue(miss.matches().isEmpty());
        assertEquals(GRAPH_NODES, miss.rows().size());
    }

    @Test public void denseGraphEnforcesAnIndependentEdgeBudget() {
        StringBuilder report = new StringBuilder();
        for (int i = 0; i < 64; ++i) {
            report.append(i).append(" 100 104");
            for (int j = 0; j < 64; ++j) report.append(' ').append(j);
            report.append('\n');
        }
        Graph result = graph(report.toString(), true, 0, 101L);
        assertEquals(64, result.rows().size());
        assertEquals(GRAPH_EDGES, result.rows().stream().mapToInt(row -> row.successors().size()).sum());
        assertEquals(64 * 64 - GRAPH_EDGES, result.omittedEdges());
        assertTrue(result.moreMatches());
        assertTrue(result.matches().size() < result.rows().size());
    }

    @Test public void emptyAndFailedReportsCannotCreateMisleadingNodes() {
        assertTrue(graph("", true, 0, null).rows().isEmpty());
        assertThrows(IllegalArgumentException.class, () -> graph("CFG lifting failed", true, 0, null));
        assertThrows(IllegalArgumentException.class, () -> graph("2 300 304 X", true, 0, null));
        assertThrows(IllegalArgumentException.class, () -> graph("2 300\n2 301", false, 0, null));
    }
}
