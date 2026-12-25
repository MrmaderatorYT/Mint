package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.ccs.mint.core.ProgramOutline;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Entries of the Defined Strings, Function Call Trees, Data Type Manager and Bookmarks windows. */
final class ReportTree {
    private static final Pattern ROW = Pattern.compile("^  ([0-9a-f]{8,16})  (.*)$");
    private static final Pattern CALLER = Pattern.compile("^  ([0-9a-f]{8,16}|\\?{8})  (call|tail call|conditional tail call|edge without a branch) +in (.*)$");
    private static final Pattern TOTAL = Pattern.compile("^/\\* (\\d+) of (\\d+) .*$");
    private static final Pattern INDIRECT = Pattern.compile("^/\\* (\\d+) indirect branch.*$");
    private static final String IMPORT = "  (import)", CALLEES = "/* calls ";
    /** The engine cuts the row of a function with a long name here, and the next row follows without a new line. */
    private static final int CUT = 191;

    /** The types that the engine always knows, with their sizes. */
    private static final Object[][] BUILT_IN = {{"bool", 1}, {"char", 1}, {"f32", 4}, {"f64", 8}, {"i8", 1}, {"i16", 2}, {"i32", 4}, {"i64", 8},
            {"u8", 1}, {"u16", 2}, {"u32", 4}, {"u64", 8}, {"void", 0}};
    static final String BUILT_IN_TYPES = "BuiltInTypes";

    private ReportTree() {}

    /** The strings of {@link com.ccs.mint.core.MintSession#strings}, one entry for each. */
    @NonNull
    static List<TreeNode> strings(@NonNull String report) {
        List<TreeNode> out = new ArrayList<>();
        for (String line : report.split("\n")) {
            Matcher row = ROW.matcher(line);
            if (row.matches()) out.add(TreeNode.leaf(TreeNode.Kind.STRING, row.group(1), row.group(2), row.group(1), Long.parseUnsignedLong(row.group(1), 16)));
        }
        return out;
    }

    /** How many strings the program has, when the report stopped before the last one. Otherwise -1. */
    static long allStrings(@NonNull String report) {
        for (String line : report.split("\n")) {
            Matcher total = TOTAL.matcher(line);
            if (total.matches() && !total.group(1).equals(total.group(2))) return Long.parseLong(total.group(2));
        }
        return -1;
    }

    /**
     * The functions that call the function of {@link com.ccs.mint.core.MintSession#xrefs}, one entry for each.
     * The entry leads to its first call. {@code parent} is the id of the entry that they are under, which names
     * every function above, so a recursive call is not opened again.
     */
    @NonNull
    static List<TreeNode> callers(@NonNull String report, @NonNull String parent, @NonNull LongFunction<ProgramFunction> functionAt) {
        Map<String, List<Long>> sites = new LinkedHashMap<>();
        Map<String, ProgramFunction> functions = new LinkedHashMap<>();
        for (String line : report.split("\n")) {
            Matcher row = CALLER.matcher(line);
            if (!row.matches()) continue;
            boolean known = row.group(1).charAt(0) != '?';
            long site = known ? Long.parseUnsignedLong(row.group(1), 16) : TreeNode.NO_ADDRESS;
            ProgramFunction function = known ? functionAt.apply(site) : null;
            // Two functions can have the same name, so the entry decides when there is one.
            String key = function == null ? row.group(3) : TreeNode.hex(function.entry());
            sites.computeIfAbsent(key, name -> new ArrayList<>()).add(site);
            functions.putIfAbsent(key, function == null ? new ProgramFunction(TreeNode.NO_ADDRESS, 0, 0, row.group(3)) : function);
        }
        List<TreeNode> out = new ArrayList<>();
        for (Map.Entry<String, List<Long>> caller : sites.entrySet()) {
            long first = caller.getValue().get(0);
            int more = caller.getValue().size() - 1;
            String detail = first == TreeNode.NO_ADDRESS ? "" : TreeNode.hex(first) + (more > 0 ? " +" + more : "");
            out.add(call(TreeNode.Kind.CALL_IN, parent, caller.getKey(), functions.get(caller.getKey()).label(), detail, first));
        }
        return out;
    }

    /** The functions and imports that the function of the report calls. {@code entryAt} has the whole name of a function. */
    @NonNull
    static List<TreeNode> callees(@NonNull String report, @NonNull String parent, @NonNull LongFunction<ProgramFunction> entryAt) {
        List<TreeNode> out = new ArrayList<>();
        boolean called = false;
        for (String line : rows(report)) {
            if (line.startsWith(CALLEES)) called = true;
            Matcher row = called ? ROW.matcher(line) : null;
            if (row == null || !row.matches()) continue;
            String name = row.group(2);
            long address = Long.parseUnsignedLong(row.group(1), 16);
            ProgramFunction function = entryAt.apply(address);
            if (name.endsWith(IMPORT)) out.add(TreeNode.leaf(TreeNode.Kind.IMPORT, parent + '/' + row.group(1),
                    name.substring(0, name.length() - IMPORT.length()), row.group(1), address));
            else out.add(call(TreeNode.Kind.CALL_OUT, parent, row.group(1), function == null ? name : function.label(), row.group(1), address));
        }
        return out;
    }

    private static List<String> rows(String report) {
        List<String> out = new ArrayList<>();
        for (String line : report.split("\n")) {
            for (; line.length() > CUT && ROW.matcher(line.substring(CUT)).matches(); line = line.substring(CUT)) out.add(line.substring(0, CUT));
            out.add(line);
        }
        return out;
    }

    /** How many calls of the function have a target that the report cannot name. */
    static long unknownCallees(@NonNull String report) {
        for (String line : report.split("\n")) {
            Matcher indirect = INDIRECT.matcher(line);
            if (indirect.matches()) return Long.parseLong(indirect.group(1));
        }
        return 0;
    }

    private static TreeNode call(TreeNode.Kind kind, String parent, String key, String name, String detail, long address) {
        String id = parent + '/' + key;
        boolean above = (parent + '/').contains('/' + key + '/');
        return above || address == TreeNode.NO_ADDRESS ? TreeNode.leaf(kind, id, name, detail, address) : TreeNode.lazy(kind, id, name, detail, address);
    }

    /** The types of the program under its name, and the types that need no declaration. */
    @NonNull
    static List<TreeNode> types(@NonNull String program, @NonNull ProgramOutline outline) {
        TreeNode builtIn = TreeNode.folder(TreeNode.Kind.FOLDER, BUILT_IN_TYPES, BUILT_IN_TYPES, String.valueOf(BUILT_IN.length));
        for (Object[] type : BUILT_IN) builtIn.add(TreeNode.leaf(TreeNode.Kind.TYPE, BUILT_IN_TYPES + '/' + type[0], (String) type[0], String.valueOf(type[1]), TreeNode.NO_ADDRESS));
        TreeNode own = TreeNode.folder(TreeNode.Kind.PROGRAM, "program", program, outline.types.isEmpty() ? "" : String.valueOf(outline.types.size()));
        for (ProgramOutline.Type type : outline.types)
            own.add(TreeNode.leaf(TreeNode.Kind.TYPE, "program/" + type.name(), type.name(), type.kind() + "  " + type.size(), TreeNode.NO_ADDRESS));
        return List.of(builtIn, own);
    }

    @NonNull
    static List<TreeNode> bookmarks(@NonNull ProgramOutline outline) {
        List<TreeNode> out = new ArrayList<>();
        for (ProgramOutline.Symbol mark : outline.bookmarks)
            out.add(TreeNode.leaf(TreeNode.Kind.BOOKMARK, TreeNode.hex(mark.address()), mark.name(), TreeNode.hex(mark.address()), mark.address()));
        return out;
    }

    /** The type of an entry that {@link #types} made for the program, or null for any other entry. */
    @Nullable
    static ProgramOutline.Type typeOf(@NonNull TreeNode node, @NonNull ProgramOutline outline) {
        if (node.id.startsWith("program/")) for (ProgramOutline.Type type : outline.types) if (type.name().equals(node.title)) return type;
        return null;
    }
}
