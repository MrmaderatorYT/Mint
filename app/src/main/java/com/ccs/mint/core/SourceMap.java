package com.ccs.mint.core;

import androidx.annotation.NonNull;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Which displayed Pseudo-C lines belong to which machine instructions.
 *
 * <p>Native code sends one row for each pair: {@code first last start end}, with zero-based
 * lines and a half-open address range. A row that ends in {@code block} covers a whole basic
 * block and proves only that the instruction is somewhere in these lines.
 */
public final class SourceMap {
    /** Lines {@code first} to {@code last} and the instructions that start in the range. */
    public static final class Row {
        public final int first, last;
        public final long start, end;
        public final boolean exact;

        Row(int first, int last, long start, long end, boolean exact) {
            this.first = first;
            this.last = last;
            this.start = start;
            this.end = end;
            this.exact = exact;
        }

        boolean contains(long address) {
            return Long.compareUnsigned(address, start) >= 0 && Long.compareUnsigned(address, end) < 0;
        }
    }

    /** The lines for one address. */
    public static final class Lines {
        public final BitSet lines;
        /** False when only the block is known. */
        public final boolean exact;

        Lines(BitSet lines, boolean exact) {
            this.lines = lines;
            this.exact = exact;
        }
    }

    private static final Pattern IR_BLOCK = Pattern.compile("^\\s*block \\d+ \\[0x([0-9a-f]+)\\.\\.0x([0-9a-f]+)\\)");
    private static final Pattern IR_INSTRUCTION = Pattern.compile("^\\s*0x([0-9a-f]+):\\s*$");

    private final List<Row> rows;

    private SourceMap(List<Row> rows) {
        this.rows = rows;
    }

    /** Reads the rows and skips any that is not well formed. */
    @NonNull
    public static SourceMap parse(@NonNull String anchors) {
        final List<Row> rows = new ArrayList<>();
        for (String text : anchors.split("\n")) {
            final String[] fields = text.split(" ");
            if (fields.length != 4 && !(fields.length == 5 && fields[4].equals("block"))) continue;
            try {
                final int first = Integer.parseInt(fields[0]), last = Integer.parseInt(fields[1]);
                if (first < 0 || last < first) continue;
                rows.add(new Row(first, last, Long.parseUnsignedLong(fields[2], 16),
                        Long.parseUnsignedLong(fields[3], 16), fields.length == 4));
            } catch (NumberFormatException ignored) {
                // A damaged row maps nothing.
            }
        }
        return new SourceMap(Collections.unmodifiableList(rows));
    }

    /** The lines that compute the instruction, or its whole block when no line names it. */
    @NonNull
    public Lines linesFor(long address) {
        final BitSet exact = new BitSet(), block = new BitSet();
        for (Row row : rows)
            if (row.contains(address)) (row.exact ? exact : block).set(row.first, row.last + 1);
        return exact.isEmpty() ? new Lines(block, false) : new Lines(exact, true);
    }

    /**
     * The lines of an IR listing for one instruction: its own operations, or the header of the
     * block that contains it when the operations are gone.
     */
    @NonNull
    public static Lines irLines(@NonNull String ir, long address) {
        final BitSet exact = new BitSet(), block = new BitSet();
        final String[] lines = ir.split("\n", -1);
        boolean own = false;
        for (int at = 0; at < lines.length; ++at) {
            final String line = lines[at];
            final Matcher header = IR_BLOCK.matcher(line);
            if (header.find()) {
                own = false;
                try {
                    if (new Row(at, at, Long.parseUnsignedLong(header.group(1), 16),
                            Long.parseUnsignedLong(header.group(2), 16), false).contains(address)) block.set(at);
                } catch (NumberFormatException ignored) {
                    // Not an address of this image.
                }
                continue;
            }
            final Matcher instruction = IR_INSTRUCTION.matcher(line);
            if (instruction.matches()) {
                try {
                    own = Long.parseUnsignedLong(instruction.group(1), 16) == address;
                } catch (NumberFormatException e) {
                    own = false;
                }
            }
            if (own && !line.trim().isEmpty()) exact.set(at);
        }
        return exact.isEmpty() ? new Lines(block, false) : new Lines(exact, true);
    }

    /** For every line of an IR listing, the instruction that it belongs to, or -1. */
    @NonNull
    public static long[] irAddresses(@NonNull String ir) {
        final String[] lines = ir.split("\n", -1);
        final long[] result = new long[lines.length];
        long address = -1;
        for (int at = 0; at < lines.length; ++at) {
            final Matcher header = IR_BLOCK.matcher(lines[at]), instruction = IR_INSTRUCTION.matcher(lines[at]);
            try {
                if (header.find()) address = Long.parseUnsignedLong(header.group(1), 16);
                else if (instruction.matches()) address = Long.parseUnsignedLong(instruction.group(1), 16);
            } catch (NumberFormatException e) {
                address = -1;
            }
            result[at] = lines[at].trim().isEmpty() ? -1 : address;
        }
        return result;
    }

    /** For every line, the row a tap opens: its own statement first, then its block, or null. */
    @NonNull
    public Row[] rowsByLine(int count) {
        final Row[] result = new Row[Math.max(count, 0)];
        for (boolean exact : new boolean[]{true, false})
            for (Row row : rows) {
                if (row.exact != exact) continue;
                for (int line = row.first; line <= row.last && line < result.length; ++line)
                    if (result[line] == null) result[line] = row;
            }
        return result;
    }
}
