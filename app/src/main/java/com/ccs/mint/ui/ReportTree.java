package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.ccs.mint.core.ProgramOutline;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongFunction;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Entries of the windows that show a report of the engine: Defined Strings, Function Call Trees, Memory Map and others. */
final class ReportTree {
    private static final Pattern ROW = Pattern.compile("^  ([0-9a-f]{8,16})  (.*)$");
    private static final Pattern CALLER = Pattern.compile("^  ([0-9a-f]{8,16}|\\?{8})  (call|tail call|conditional tail call|edge without a branch) +in (.*)$");
    private static final Pattern TOTAL = Pattern.compile("^/\\* (\\d+) of (\\d+) .*$");
    private static final Pattern INDIRECT = Pattern.compile("^/\\* (\\d+) indirect branch.*$");
    private static final String IMPORT = "  (import)", CALLEES = "/* calls ";
    /** The engine cuts the row of a function with a long name here, and the next row follows without a new line. */
    private static final int CUT = 191;
    private static final Pattern BLOCK = Pattern.compile("^([0-9a-f]+)\t(.*) \\[0x[0-9a-f]+, 0x[0-9a-f]+\\) ([r-][w-][x-]) \\| file-backed (\\d+) / (\\d+) bytes$");
    private static final Pattern FORMAT = Pattern.compile("^Format: (.+?) \\| (.+?) \\| .*\nData byte order: (\\S+)");
    private static final Pattern PATCHED = Pattern.compile("(?m)^Patched bytes land in original-container metadata \\(not re-read\\): (.+)$");
    /** The zeroes of thread-local variables. ELF gives them an address that belongs to the section after them. */
    private static final String THREAD_ZEROES = ".tbss";
    private static final Pattern WRITTEN = Pattern.compile("^  (?:via value (\\d+)|via (\\S+)|absolute 0x([0-9a-f]+)) — \\d+ slots, (\\d+) bytes$");
    private static final Pattern SLOT = Pattern.compile("^ {4}([+-]\\d+) +(\\d+) +#+ +(\\d+)$");
    private static final Pattern UNPLACED = Pattern.compile("^(?:  |This function's )(\\d+) (?:stores? used a run-time index|writes all use run-time indices).*$");
    private static final Pattern WRITERS = Pattern.compile("^functions that write +(\\d+)$"), SITES = Pattern.compile("^store sites +(\\d+)$"),
            WRITTEN_BYTES = Pattern.compile("^bytes written per pass +(\\d+)$"), WRITER = Pattern.compile("^  (.{26}) +(\\d+) sites +(\\d+) B$"),
            COVERED = Pattern.compile("^/\\* covers the first (\\d+) of (\\d+) functions \\*/$"), FAILED = Pattern.compile("^/\\* (\\d+) function\\(s\\) failed to lift \\*/$");
    /** How much of the name of a function that row has room for. */
    private static final int WRITER_NAME = 26;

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

    /** The types of the program under its name, and the types that need no declaration under {@code known}. */
    @NonNull
    static List<TreeNode> types(@NonNull String program, @NonNull ProgramOutline outline, @NonNull String known) {
        TreeNode builtIn = TreeNode.folder(TreeNode.Kind.FOLDER, BUILT_IN_TYPES, known, String.valueOf(BUILT_IN.length));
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

    // -------------------------------------------------------------- memory map

    /** Whether the bytes of a part of the memory are in the file: all of them, only the first ones, or none. */
    record InFile(@NonNull String all, @NonNull String some, @NonNull String none) {
        private String of(long stored, long size) { return stored <= 0 ? none : stored < size ? some : all; }
    }

    /** The rows of the Memory Map, and how long the memory of each is by its id. */
    record Memory(@NonNull List<TreeNode> blocks, @NonNull Map<String, Long> sizes) {
        /** The row of an address: the section when its block is open, and the block itself otherwise. */
        @Nullable
        TreeNode at(long address, @NonNull Predicate<TreeNode> open) {
            for (TreeNode block : blocks) {
                if (!contains(block, address)) continue;
                if (open.test(block)) for (TreeNode section : block.children) if (contains(section, address)) return section;
                return block;
            }
            return null;
        }

        private boolean contains(TreeNode row, long address) { return Long.compareUnsigned(address - row.address, sizes.get(row.id)) < 0; }
    }

    /** The blocks of {@link com.ccs.mint.core.MintSession#memoryBlocks} with the sections of the file that are in them. */
    @NonNull
    static Memory memory(@NonNull String report, @NonNull ProgramOutline outline, @NonNull InFile words) {
        Memory out = new Memory(new ArrayList<>(), new LinkedHashMap<>());
        for (String line : report.split("\n")) {
            Matcher row = BLOCK.matcher(line);
            if (!row.matches()) continue;
            long start = Long.parseUnsignedLong(row.group(1), 16), stored = Long.parseUnsignedLong(row.group(4)), size = Long.parseUnsignedLong(row.group(5));
            String name = row.group(2), permissions = row.group(3);
            TreeNode block = TreeNode.branch(TreeNode.Kind.BLOCK, name + '@' + start, name, extent(start, size, permissions, words.of(stored, size)), start);
            out.sizes.put(block.id, size);
            for (ProgramOutline.Section section : outline.sections) {
                long into = section.start() - start;
                // A PE file has one section in each block, with the same name.
                if (Long.compareUnsigned(into, size) >= 0 || into == 0 && section.name().equals(name)) continue;
                String kept = THREAD_ZEROES.equals(section.name()) ? words.none : words.of(stored - into, section.size());
                TreeNode child = TreeNode.leaf(TreeNode.Kind.SECTION, block.id + '/' + section.name() + '@' + section.start(), section.name(),
                        extent(section.start(), section.size(), section.permissions(), kept), section.start());
                block.add(child);
                out.sizes.put(child.id, section.size());
            }
            out.blocks.add(block);
        }
        return out;
    }

    /** What kind of file the report is about, such as {@code ELF64, arm64, little-endian}, or null when it does not say. */
    @Nullable
    static String format(@NonNull String report) {
        Matcher found = FORMAT.matcher(report);
        return found.find() ? found.group(1) + ", " + found.group(2) + ", " + found.group(3) : null;
    }

    /** The parts of the file that a patch has changed and that Mint does not read again, or null without one. */
    @Nullable
    static String patchedParts(@NonNull String report) {
        Matcher found = PATCHED.matcher(report);
        return found.find() ? found.group(1) : null;
    }

    /** The cells of the Memory Map. As in Ghidra the end is the last address that belongs to the block. */
    private static String extent(long start, long size, String permissions, String stored) {
        return TableColumns.cells(TreeNode.hex(start), TreeNode.hex(start + Math.max(1, size) - 1), "0x" + Long.toHexString(size), permissions, stored);
    }

    // ----------------------------------------------------------- memory writes

    /** The words of the Memory Writes window. */
    interface WriteTexts {
        /** Memory whose address is in a register, or is a value of the function that no register holds. */
        @NonNull String register(@NonNull String name);
        @NonNull String computed(@NonNull String number);
        /** The line about writes whose place is known only at run time. */
        @NonNull String unplaced(@NonNull String count);
        /** The line with the sums of the whole program, and what its list leaves out. */
        @NonNull String writers(@NonNull String count);
        @NonNull String busiest(int shown);
        @NonNull String covered(@NonNull String first, @NonNull String all);
        @NonNull String failed(@NonNull String count);
    }

    /**
     * Where a function writes, from {@link com.ccs.mint.core.MintSession#writeMap}: one folder for each pointer, and in
     * it the distances from there. The cells are the bytes and how many instructions write them. {@code function} tells
     * the folders of one function from those of another.
     */
    @NonNull
    static List<TreeNode> writes(@NonNull String report, @NonNull String function, @NonNull ProgramIndex names, @NonNull WriteTexts texts) {
        List<TreeNode> out = new ArrayList<>();
        List<String[]> slots = new ArrayList<>();
        Matcher group = null;
        String unplaced = null;
        for (String line : (report + "\n").split("\n", -1)) {
            Matcher next = WRITTEN.matcher(line), slot = SLOT.matcher(line), rest = UNPLACED.matcher(line);
            if (slot.matches()) slots.add(new String[]{slot.group(1), slot.group(2), slot.group(3)});
            else if (group != null) {
                out.add(written(group, function + '/' + out.size(), slots, names, texts));
                slots.clear();
                group = null;
            }
            if (next.matches()) group = next;
            else if (rest.matches()) unplaced = rest.group(1);
        }
        if (unplaced != null) out.add(TreeNode.leaf(TreeNode.Kind.NOTE, "unplaced", texts.unplaced(unplaced), "", TreeNode.NO_ADDRESS));
        return out;
    }

    private static TreeNode written(Matcher group, String id, List<String[]> slots, ProgramIndex names, WriteTexts texts) {
        final boolean fixed = group.group(3) != null;
        final long base = fixed ? Long.parseUnsignedLong(group.group(3), 16) : 0;
        final String title = fixed ? place(base, names) : group.group(2) != null ? texts.register(group.group(2)) : texts.computed(group.group(1));
        final String cells = TableColumns.cells(group.group(4), String.valueOf(slots.stream().mapToLong(slot -> Long.parseLong(slot[2])).sum()));
        // One write to one fixed address says everything in a line.
        if (fixed && slots.size() == 1 && Long.parseLong(slots.get(0)[0]) == 0) return TreeNode.leaf(TreeNode.Kind.LABEL, id, title, cells, base);
        final TreeNode out = TreeNode.folder(TreeNode.Kind.POINTER, id, title, cells);
        for (String[] slot : slots) {
            final long offset = Long.parseLong(slot[0]);
            out.add(TreeNode.leaf(TreeNode.Kind.WRITE, id + '/' + offset, fixed ? place(base + offset, names) : offset(offset),
                    TableColumns.cells(slot[1], slot[2]), fixed ? base + offset : TreeNode.NO_ADDRESS));
        }
        return out;
    }

    private static String place(long address, ProgramIndex names) {
        final String label = names.labelAt(address);
        return label == null ? "0x" + TreeNode.hex(address) : label;
    }

    private static String offset(long offset) { return offset < 0 ? "-0x" + Long.toHexString(-offset) : "+0x" + Long.toHexString(offset); }

    /** The functions of {@link com.ccs.mint.core.MintSession#programWrites} that write most, under the sums of the program. */
    @NonNull
    static List<TreeNode> writers(@NonNull String report, @NonNull ProgramIndex names, @NonNull WriteTexts texts) {
        String count = "", sites = "", bytes = "";
        List<TreeNode> functions = new ArrayList<>(), out = new ArrayList<>();
        for (String line : report.split("\n")) {
            Matcher writers = WRITERS.matcher(line), all = SITES.matcher(line), sum = WRITTEN_BYTES.matcher(line), row = WRITER.matcher(line),
                    covered = COVERED.matcher(line), failed = FAILED.matcher(line);
            if (writers.matches()) count = writers.group(1);
            else if (all.matches()) sites = all.group(1);
            else if (sum.matches()) bytes = sum.group(1);
            else if (row.matches()) functions.add(writer("writer/" + functions.size(), row.group(1).trim(), TableColumns.cells(row.group(3), row.group(2)), names));
            else if (covered.matches()) out.add(TreeNode.leaf(TreeNode.Kind.NOTE, "covered", texts.covered(covered.group(1), covered.group(2)), "", TreeNode.NO_ADDRESS));
            else if (failed.matches()) out.add(TreeNode.leaf(TreeNode.Kind.NOTE, "failed", texts.failed(failed.group(1)), "", TreeNode.NO_ADDRESS));
        }
        if (functions.isEmpty()) return List.of();
        TreeNode root = TreeNode.folder(TreeNode.Kind.PROGRAM, "writers", texts.writers(count), TableColumns.cells(bytes, sites));
        functions.forEach(root::add);
        if (!count.equals(String.valueOf(functions.size())))
            out.add(0, TreeNode.leaf(TreeNode.Kind.NOTE, "busiest", texts.busiest(functions.size()), "", TreeNode.NO_ADDRESS));
        out.add(0, root);
        return out;
    }

    /** Only a name that means one function leads there. The start of a long name can be that of several. */
    private static TreeNode writer(String id, String name, String cells, ProgramIndex names) {
        final boolean cut = name.length() == WRITER_NAME;
        ProgramFunction found = null;
        for (ProgramFunction function : names.functions) {
            if (!(cut ? function.label().startsWith(name) : function.label().equals(name))) continue;
            if (found != null) return TreeNode.leaf(TreeNode.Kind.FUNCTION, id, cut ? name + '…' : name, cells, TreeNode.NO_ADDRESS);
            found = function;
        }
        return found == null ? TreeNode.leaf(TreeNode.Kind.FUNCTION, id, cut ? name + '…' : name, cells, TreeNode.NO_ADDRESS)
                : TreeNode.leaf(TreeNode.Kind.FUNCTION, id, found.label(), cells, found.entry());
    }

    /** The type of an entry that {@link #types} made for the program, or null for any other entry. */
    @Nullable
    static ProgramOutline.Type typeOf(@NonNull TreeNode node, @NonNull ProgramOutline outline) {
        if (node.id.startsWith("program/")) for (ProgramOutline.Type type : outline.types) if (type.name().equals(node.title)) return type;
        return null;
    }
}
