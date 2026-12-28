package com.ccs.mint.ui;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Budgets apply before allocating formatted listing lines or graph view nodes. */
final class WorkspacePages {
    static final int LISTING_ROWS = 1024;
    static final int GRAPH_NODES = 512;
    static final int GRAPH_EDGES = 2048;
    private static final int FOCUS_LABELS = 8;
    private static final Pattern CALL = Pattern.compile("(\\d+) (\\d+)");
    private static final Pattern BLOCK = Pattern.compile("(\\d+) (\\d+) (\\d+)");
    private static final Pattern TARGET = Pattern.compile(" (\\d+)");

    private WorkspacePages() {}

    record Listing(int count, Long next) {}

    /** One lookahead row distinguishes an exact fit from another in-range page. */
    static Listing listing(long[] addresses, int count, long stop) {
        int shown = 0;
        while (shown < count && Long.compareUnsigned(addresses[shown], stop) < 0) {
            if (shown > 0 && Long.compareUnsigned(addresses[shown], addresses[shown - 1]) <= 0)
                throw new IllegalArgumentException("Listing address did not advance");
            if (shown == LISTING_ROWS) return new Listing(shown, addresses[shown]);
            shown++;
        }
        return new Listing(shown, null);
    }

    record Row(int id, long start, long end, List<Integer> successors) {}
    record Graph(int first, int total, List<Row> rows, int omittedEdges, List<Integer> matches, boolean moreMatches) {}

    /** The native report is a string. Scan row boundaries without splitting or indexing the whole graph. */
    static Graph graph(String report, boolean cfg, int page, Long focus) {
        if (page < 0) throw new IllegalArgumentException("Invalid graph page");
        Matcher header = (cfg ? BLOCK : CALL).matcher(report);
        int total = 0;
        List<Integer> matches = new ArrayList<>();
        boolean moreMatches = false;
        for (int at = 0; at < report.length();) {
            int end = endOfRow(report, at);
            if (cfg && focus != null && !moreMatches) {
                readHeader(header, report, at, end);
                if (Long.compareUnsigned(focus, Long.parseUnsignedLong(header.group(2))) >= 0
                        && Long.compareUnsigned(focus, Long.parseUnsignedLong(header.group(3))) < 0) {
                    if (matches.isEmpty()) page = total / GRAPH_NODES;
                    if (matches.size() < FOCUS_LABELS) matches.add(Integer.parseInt(header.group(1)));
                    else moreMatches = true;
                }
            }
            total++;
            at = end + 1;
        }

        int first = Math.min(page, Math.max(0, total - 1) / GRAPH_NODES) * GRAPH_NODES;
        int at = 0;
        for (int skip = 0; skip < first; ++skip) at = endOfRow(report, at) + 1;
        List<Row> rows = new ArrayList<>();
        Set<Integer> ids = new HashSet<>();
        int[] edgesAt = new int[GRAPH_NODES];
        while (at < report.length() && rows.size() < GRAPH_NODES) {
            int end = endOfRow(report, at);
            readHeader(header, report, at, end);
            int id = Integer.parseInt(header.group(1));
            if (!ids.add(id)) throw new IllegalArgumentException("Duplicate graph node " + id);
            edgesAt[rows.size()] = header.end();
            rows.add(new Row(id, Long.parseUnsignedLong(header.group(2)),
                    cfg ? Long.parseUnsignedLong(header.group(3)) : 0, new ArrayList<>()));
            at = end + 1;
        }

        // A dense switch can exceed the edge budget even when its blocks fit.
        int drawn = 0, omitted = 0;
        Matcher target = TARGET.matcher(report);
        for (int i = 0; i < rows.size(); i++) {
            int cursor = edgesAt[i], end = endOfRow(report, cursor);
            while (cursor < end) {
                if (!target.region(cursor, end).lookingAt()) throw new IllegalArgumentException("Invalid graph edge");
                int id = Integer.parseInt(target.group(1));
                if (drawn < GRAPH_EDGES && ids.contains(id)) {
                    rows.get(i).successors().add(id);
                    drawn++;
                } else omitted++;
                cursor = target.end();
            }
        }
        return new Graph(first, total, rows, omitted, matches, moreMatches);
    }

    private static int endOfRow(String report, int start) {
        int newline = report.indexOf('\n', start);
        return newline < 0 ? report.length() : newline;
    }

    private static void readHeader(Matcher header, String report, int start, int end) {
        if (!header.region(start, end).lookingAt())
            throw new IllegalArgumentException(report.substring(start, Math.min(start + 200, end)));
    }
}
