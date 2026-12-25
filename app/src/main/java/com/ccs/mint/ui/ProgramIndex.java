package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.ccs.mint.core.EntryReferences;
import com.ccs.mint.core.ProgramOutline;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.IntToLongFunction;

/** What the windows need to name an address of the open program. An edit makes a new index. */
final class ProgramIndex {
    static final ProgramIndex EMPTY = new ProgramIndex(List.of(), new ProgramOutline(), Map.of(), false);

    /** The names that Ghidra looks for when it opens a program, and the first call of an Android library. */
    private static final List<String> STARTS = List.of("main", "_main", "wmain", "WinMain", "wWinMain");
    private static final String LIBRARY_START = "JNI_OnLoad";
    /** The IR, the graph and the code of every method of a DEX file count from here, whichever method it is. */
    private static final long METHOD_START = 0xd0000000L;
    /** The Listing has room for this much of a method before the next one begins. */
    private static final long METHOD_ROOM = 0x100000L;
    static final long NO_ENTRY = -1;

    /** Code that runs on without any of another function in between. */
    private record Part(long start, long end, ProgramFunction function) {}

    /** In address order. */
    final List<ProgramFunction> functions;
    final ProgramOutline outline;
    private final Map<Long, EntryReferences> references;
    private final Map<Long, ProgramFunction> byEntry = new HashMap<>();
    private final Map<Long, String> labels = new HashMap<>();
    private final Map<Long, ProgramOutline.Section> sections = new HashMap<>();
    private final Map<String, Long> linkable = new HashMap<>();
    /** In address order as well, and where the furthest of them up to each one ends. */
    private final List<Part> parts = new ArrayList<>();
    private final long[] reach;
    private final boolean dalvik;

    /** {@code dalvik} for the methods of a DEX file, which have no memory around them. */
    ProgramIndex(@NonNull List<ProgramFunction> functions, @NonNull ProgramOutline outline, @NonNull Map<Long, EntryReferences> references, boolean dalvik) {
        this.functions = new ArrayList<>(functions);
        this.functions.sort((a, b) -> Long.compareUnsigned(a.entry(), b.entry()));
        this.outline = outline;
        this.references = references;
        this.dalvik = dalvik;
        for (ProgramFunction function : this.functions) {
            byEntry.put(function.entry(), function);
            if (function.name() != null && isIdentifier(function.name())) linkable.put(function.name(), function.entry());
            final long[] pieces = outline.pieces.getOrDefault(function.entry(), new long[]{function.entry(), function.entry() + Math.max(1, function.size())});
            for (int at = 0; at < pieces.length; at += 2) parts.add(new Part(pieces[at], pieces[at + 1], function));
        }
        parts.sort((a, b) -> Long.compareUnsigned(a.start, b.start));
        reach = new long[parts.size()];
        for (int at = 0; at < reach.length; ++at) {
            reach[at] = parts.get(at).end;
            if (at > 0 && Long.compareUnsigned(reach[at - 1], reach[at]) > 0) reach[at] = reach[at - 1];
        }
        for (ProgramOutline.Symbol label : outline.labels) labels.putIfAbsent(label.address(), label.name());
        labels.putAll(outline.names);
        for (ProgramOutline.Section section : outline.sections) sections.put(section.start(), section);
    }

    @Nullable ProgramFunction entryAt(long address) { return byEntry.get(address); }
    @Nullable String labelAt(long address) { return labels.get(address); }
    @Nullable ProgramOutline.Section sectionStart(long address) { return sections.get(address); }
    @Nullable EntryReferences referencesTo(long entry) { return references.get(entry); }

    /** The function that starts at the address, or whose code has it. */
    @Nullable ProgramFunction functionAt(long address) { return functionAt(address, NO_ENTRY); }

    /**
     * Functions can share code. Then it is the one with the entry {@code reading}, when the address is in its code too,
     * and otherwise the one that starts there or nearest before.
     */
    @Nullable
    ProgramFunction functionAt(long address, long reading) {
        ProgramFunction found = byEntry.get(address);
        if (address == reading && found != null) return found;
        for (int at = lastUpTo(address, reach.length, i -> parts.get(i).start); at >= 0 && Long.compareUnsigned(address, reach[at]) < 0; --at) {
            final Part part = parts.get(at);
            if (Long.compareUnsigned(address, part.end) >= 0) continue;
            if (part.function.entry() == reading) return part.function;
            if (found == null) found = part.function;
        }
        return found;
    }

    @Nullable
    ProgramFunction next(long address) {
        int at = lastEntryUpTo(address) + 1;
        while (at < functions.size() && !isListed(functions.get(at))) ++at;
        return at < functions.size() ? functions.get(at) : null;
    }

    /** The start of the current function first, as in Ghidra, and then the function before it. */
    @Nullable
    ProgramFunction previous(long address) {
        int at = lastEntryUpTo(address);
        if (at >= 0 && functions.get(at).entry() == address) --at;
        while (at >= 0 && !isListed(functions.get(at))) --at;
        return at >= 0 ? functions.get(at) : null;
    }

    /** False for a method that a DEX file only names. Its code is elsewhere, so the Listing has no row for it. */
    private boolean isListed(ProgramFunction function) { return !dalvik || function.instructions() > 0; }

    /** What to add to an address in the IR, the graph or the code of a function to find it in the Listing. */
    long shift(long entry) { return dalvik ? entry - METHOD_START : 0; }

    /**
     * Where a number in the code of the function with this entry leads, or {@link ListingRow#NO_TARGET}. The only
     * addresses in a method of a DEX file are its own.
     */
    long target(long number, long entry) {
        if (!dalvik) return number;
        return entry != NO_ENTRY && Long.compareUnsigned(number - METHOD_START, METHOD_ROOM) < 0 ? number + shift(entry) : ListingRow.NO_TARGET;
    }

    /** The function whose rows come after those of the address when the Listing has no memory in between, or null. */
    @Nullable ProgramFunction continues(long address) { return dalvik ? next(address) : null; }

    /** Where a program opens that nobody has looked at yet. */
    long start() {
        for (String name : STARTS) for (ProgramFunction function : functions) if (name.equals(function.name())) return function.entry();
        if (outline.entry != ProgramOutline.NO_ADDRESS) return outline.entry;
        for (ProgramFunction function : functions) if (LIBRARY_START.equals(function.name())) return function.entry();
        // A DEX file lists the methods that it only refers to as well, and those have no code.
        for (ProgramFunction function : functions) if (function.instructions() > 0) return function.entry();
        return functions.isEmpty() ? outline.sections.isEmpty() ? 0 : outline.sections.get(0).start() : functions.get(0).entry();
    }

    private int lastEntryUpTo(long address) { return lastUpTo(address, functions.size(), i -> functions.get(i).entry()); }

    /** The last one of {@code size} things in address order that does not start after the address, or -1. */
    private static int lastUpTo(long address, int size, IntToLongFunction start) {
        int low = 0, high = size;
        while (low < high) {
            int middle = (low + high) >>> 1;
            if (Long.compareUnsigned(start.applyAsLong(middle), address) <= 0) low = middle + 1;
            else high = middle;
        }
        return low - 1;
    }

    /** The address of the function or label with this name, or null. */
    @Nullable
    Long find(@NonNull String name) {
        for (ProgramFunction function : functions) if (name.equals(function.label())) return function.entry();
        for (Map.Entry<Long, String> label : labels.entrySet()) if (name.equals(label.getValue())) return label.getKey();
        return null;
    }

    /** Function names that can be linked in code: a plain identifier that means one function. */
    @NonNull
    Map<String, Long> linkable() { return Collections.unmodifiableMap(linkable); }

    private static boolean isIdentifier(String name) {
        if (name.isEmpty() || Character.isDigit(name.charAt(0))) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c != '_' && !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z')) return false;
        }
        return true;
    }
}
