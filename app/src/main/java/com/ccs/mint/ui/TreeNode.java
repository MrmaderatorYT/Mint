package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** One entry of a tree window, such as the Symbol Tree. */
final class TreeNode {
    static final long NO_ADDRESS = -1;

    enum Kind { FOLDER, PROGRAM, BLOCK, SECTION, LIBRARY, IMPORT, FUNCTION, LABEL, NAMESPACE, TYPE, STRING, BOOKMARK, CALL_IN, CALL_OUT, POINTER, WRITE, NOTE }

    /** One visible entry. */
    record Row(TreeNode node, int depth, boolean open) {}

    final Kind kind;
    /** Names the entry among all others of its window, also after a reload. */
    final String id;
    final String title;
    /** Shown dimmed at the end of the row. In a table these are the cells, see {@link TableColumns}. */
    final String detail;
    /** Where the entry leads. */
    final long address;
    /** Null for an entry that nothing can be under. An empty list of a {@link #loads} entry is not known yet. */
    @Nullable final List<TreeNode> children;
    /** The children are asked for when the entry is opened. */
    final boolean loads;
    private String key;

    private TreeNode(Kind kind, String id, String title, String detail, long address, @Nullable List<TreeNode> children, boolean loads) {
        this.kind = kind;
        this.id = id;
        this.title = title;
        this.detail = detail;
        this.address = address;
        this.children = children;
        this.loads = loads;
    }

    static TreeNode leaf(Kind kind, String id, String title, String detail, long address) {
        return new TreeNode(kind, id, title, detail, address, null, false);
    }

    static TreeNode folder(Kind kind, String id, String title, String detail) {
        return new TreeNode(kind, id, title, detail, NO_ADDRESS, new ArrayList<>(), false);
    }

    /** An entry that leads somewhere and has others under it. */
    static TreeNode branch(Kind kind, String id, String title, String detail, long address) {
        return new TreeNode(kind, id, title, detail, address, new ArrayList<>(), false);
    }

    /** An entry that leads somewhere and whose children are asked for later. */
    static TreeNode lazy(Kind kind, String id, String title, String detail, long address) {
        return new TreeNode(kind, id, title, detail, address, new ArrayList<>(), true);
    }

    TreeNode add(TreeNode child) {
        children.add(child);
        return this;
    }

    /** True when something is under the entry, or can be. */
    boolean isFolder() { return children != null && (loads || !children.isEmpty()); }

    /** With eight digits or more. A filter needs this for every entry of a large program, so it is not a format. */
    static String hex(long address) {
        String digits = Long.toHexString(address);
        return digits.length() >= 8 ? digits : "00000000".substring(digits.length()) + digits;
    }

    private boolean matches(String query) {
        if (key == null) key = (title + '\n' + (address == NO_ADDRESS ? "" : hex(address)) + '\n' + detail).toLowerCase(Locale.ROOT);
        return key.contains(query);
    }

    /**
     * The rows on the screen: every open folder, or with a filter every match under the folders that hold it.
     * A folder without a match is left out.
     */
    @NonNull
    static List<Row> rows(@NonNull List<TreeNode> roots, @NonNull Set<String> open, @NonNull String filter) {
        List<Row> out = new ArrayList<>();
        String query = filter.trim().toLowerCase(Locale.ROOT);
        for (TreeNode root : roots) {
            if (query.isEmpty()) root.append(out, open, 0);
            else root.appendMatches(out, query, 0);
        }
        return out;
    }

    private void append(List<Row> out, Set<String> open, int depth) {
        boolean shown = children != null && open.contains(id);
        out.add(new Row(this, depth, shown));
        if (shown) for (TreeNode child : children) child.append(out, open, depth + 1);
    }

    private boolean appendMatches(List<Row> out, String query, int depth) {
        if (children == null || loads) {
            if (kind == Kind.NOTE || !matches(query)) return false;
            out.add(new Row(this, depth, false));
            return true;
        }
        int at = out.size();
        out.add(new Row(this, depth, true));
        boolean any = false;
        for (TreeNode child : children) any |= child.appendMatches(out, query, depth + 1);
        if (!any) out.remove(at);
        return any;
    }
}
