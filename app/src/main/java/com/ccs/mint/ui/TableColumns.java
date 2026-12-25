package com.ccs.mint.ui;

import androidx.annotation.NonNull;

import java.util.Arrays;
import java.util.List;

/**
 * The columns of a window that shows a table, such as the Memory Map. The cells of a row are the parts of its
 * {@link TreeNode#detail} between tabs. They are written in a font whose characters all have the same width, so spaces
 * put them under each other.
 */
final class TableColumns {
    /** A narrow window leaves out the columns with the highest {@code rank} first. That of rank 0 always stays. */
    record Column(@NonNull String title, boolean number, int rank) {}

    private static final String GAP = "  ";

    private final Column[] columns;
    /** The longest cell of each column, in characters. */
    private final int[] widths;

    TableColumns(@NonNull Column... columns) {
        this.columns = columns;
        widths = new int[columns.length];
        measure(List.of());
    }

    @NonNull static String cells(@NonNull String... cells) { return String.join("\t", cells); }

    /** Makes room for the cells of all entries, also of those in closed folders, so that opening one moves nothing. */
    void measure(@NonNull List<TreeNode> nodes) {
        for (int i = 0; i < columns.length; ++i) widths[i] = columns[i].title.length();
        widen(nodes);
    }

    private void widen(List<TreeNode> nodes) {
        for (TreeNode node : nodes) {
            String[] cells = node.detail.split("\t", -1);
            // A note below the table has no cells.
            if (cells.length == columns.length) for (int i = 0; i < cells.length; ++i) widths[i] = Math.max(widths[i], cells[i].length());
            if (node.children != null) widen(node.children);
        }
    }

    /** The highest rank that has room in a line of {@code characters}, together with all lower ones. */
    int rankFor(int characters) {
        int rank = Arrays.stream(columns).mapToInt(Column::rank).max().orElse(0);
        while (rank > 0 && length(rank) > characters) --rank;
        return rank;
    }

    /** How many characters a row has with the columns up to a rank. */
    int length(int rank) {
        int length = -GAP.length();
        for (int i = 0; i < columns.length; ++i) if (columns[i].rank <= rank) length += widths[i] + GAP.length();
        return Math.max(0, length);
    }

    @NonNull String heading(int rank) { return line(Arrays.stream(columns).map(Column::title).toArray(String[]::new), rank); }

    /** The cells of an entry under their headings, or its detail as it is when it has none. */
    @NonNull
    String row(@NonNull TreeNode node, int rank) {
        String[] cells = node.detail.split("\t", -1);
        return cells.length == columns.length ? line(cells, rank) : node.detail;
    }

    private String line(String[] cells, int rank) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < cells.length; ++i) {
            if (columns[i].rank > rank) continue;
            if (out.length() > 0) out.append(GAP);
            String space = " ".repeat(widths[i] - cells[i].length());
            out.append(columns[i].number ? space + cells[i] : cells[i] + space);
        }
        return out.toString();
    }

    /** What a screen reader says about an entry: each cell after the title of its column, also the ones left out. */
    @NonNull
    String describe(@NonNull TreeNode node) {
        String[] cells = node.detail.split("\t", -1);
        StringBuilder out = new StringBuilder(node.title);
        if (cells.length != columns.length) return node.detail.isEmpty() ? node.title : out.append(", ").append(node.detail).toString();
        for (int i = 0; i < cells.length; ++i) if (!cells[i].isEmpty()) out.append(", ").append(columns[i].title).append(' ').append(cells[i]);
        return out.toString();
    }
}
