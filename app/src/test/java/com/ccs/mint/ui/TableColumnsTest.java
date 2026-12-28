package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

import java.util.List;

/** The columns of the Memory Map and of Memory Writes. */
public final class TableColumnsTest {
    private static TreeNode node(String title, String... cells) { return TreeNode.leaf(TreeNode.Kind.SECTION, title, title, TableColumns.cells(cells), 0); }

    private static TableColumns columns() {
        return new TableColumns(new TableColumns.Column("Start", true, 0), new TableColumns.Column("Access", false, 1), new TableColumns.Column("Size", true, 2));
    }

    @Test
    public void theCellsStandUnderTheirTitles() {
        TableColumns columns = columns();
        TreeNode block = TreeNode.branch(TreeNode.Kind.BLOCK, "seg", "seg", TableColumns.cells("1000", "r-x", "0x10"), 0).add(node(".text", "1000000", "rw-", "0x8"));
        columns.measure(List.of(block));
        assertEquals("  Start  Access  Size", columns.heading(2));
        assertEquals("   1000  r-x     0x10", columns.row(block, 2));
        // The rows of a closed folder take part, so that opening it moves nothing.
        assertEquals("1000000  rw-      0x8", columns.row(block.children.get(0), 2));
    }

    @Test
    public void aNarrowWindowLeavesOutTheLeastImportantColumns() {
        TableColumns columns = columns();
        columns.measure(List.of(node("a", "1000", "r-x", "0x10")));
        assertEquals("Start  Access  Size", columns.heading(columns.rankFor(19)));
        assertEquals("Start  Access", columns.heading(columns.rankFor(18)));
        assertEquals("Start", columns.heading(columns.rankFor(12)));
        // One column stays even when there is no room for it.
        assertEquals("Start", columns.heading(columns.rankFor(0)));
        assertEquals("Start", columns.heading(columns.rankFor(-40)));
    }

    @Test
    public void aScreenReaderHearsEveryCellWithItsTitle() {
        assertEquals("seg1, Start 1000, Access r-x, Size 0x10", columns().describe(node("seg1", "1000", "r-x", "0x10")));
        assertEquals("a note", columns().describe(TreeNode.leaf(TreeNode.Kind.NOTE, "n", "a note", "", TreeNode.NO_ADDRESS)));
    }

    @Test
    public void aNoteHasNoCells() {
        TableColumns columns = columns();
        TreeNode note = TreeNode.leaf(TreeNode.Kind.NOTE, "n", "a note", "", TreeNode.NO_ADDRESS);
        columns.measure(List.of(note));
        assertEquals("", columns.row(note, 2));
        assertEquals("Start  Access  Size", columns.heading(2));
    }
}
