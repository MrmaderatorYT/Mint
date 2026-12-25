package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.ccs.mint.core.EntryReferences;
import com.ccs.mint.core.ProgramOutline;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** What the windows need to name an address of the open program. An edit makes a new index. */
final class ProgramIndex {
    static final ProgramIndex EMPTY = new ProgramIndex(List.of(), new ProgramOutline(), Map.of());

    /** The names that Ghidra looks for when it opens a program, and the first call of an Android library. */
    private static final List<String> STARTS = List.of("main", "_main", "wmain", "WinMain", "wWinMain");
    private static final String LIBRARY_START = "JNI_OnLoad";

    /** In address order. */
    final List<ProgramFunction> functions;
    final ProgramOutline outline;
    private final Map<Long, EntryReferences> references;
    private final Map<Long, ProgramFunction> byEntry = new HashMap<>();
    private final Map<Long, String> labels = new HashMap<>();
    private final Map<Long, ProgramOutline.Section> sections = new HashMap<>();

    ProgramIndex(@NonNull List<ProgramFunction> functions, @NonNull ProgramOutline outline, @NonNull Map<Long, EntryReferences> references) {
        this.functions = new ArrayList<>(functions);
        this.functions.sort((a, b) -> Long.compareUnsigned(a.entry(), b.entry()));
        this.outline = outline;
        this.references = references;
        for (ProgramFunction function : functions) byEntry.put(function.entry(), function);
        for (ProgramOutline.Symbol label : outline.labels) labels.putIfAbsent(label.address(), label.name());
        labels.putAll(outline.names);
        for (ProgramOutline.Section section : outline.sections) sections.put(section.start(), section);
    }

    @Nullable ProgramFunction entryAt(long address) { return byEntry.get(address); }
    @Nullable String labelAt(long address) { return labels.get(address); }
    @Nullable ProgramOutline.Section sectionStart(long address) { return sections.get(address); }
    @Nullable EntryReferences referencesTo(long entry) { return references.get(entry); }

    /** The function that holds the address. Functions can overlap, so the nearest entry is not always the one. */
    @Nullable
    ProgramFunction functionAt(long address) {
        for (int at = lastEntryUpTo(address), tried = 0; at >= 0 && tried < 64; --at, ++tried)
            if (functions.get(at).contains(address)) return functions.get(at);
        return null;
    }

    @Nullable
    ProgramFunction next(long address) {
        int at = lastEntryUpTo(address) + 1;
        return at < functions.size() ? functions.get(at) : null;
    }

    /** The start of the current function first, as in Ghidra, and then the function before it. */
    @Nullable
    ProgramFunction previous(long address) {
        int at = lastEntryUpTo(address);
        if (at >= 0 && functions.get(at).entry() == address) --at;
        return at >= 0 ? functions.get(at) : null;
    }

    /** Where a program opens that nobody has looked at yet. */
    long start() {
        for (String name : STARTS) for (ProgramFunction function : functions) if (name.equals(function.name())) return function.entry();
        if (outline.entry != ProgramOutline.NO_ADDRESS) return outline.entry;
        for (ProgramFunction function : functions) if (LIBRARY_START.equals(function.name())) return function.entry();
        // A DEX file lists the methods that it only refers to as well, and those have no code.
        for (ProgramFunction function : functions) if (function.instructions() > 0) return function.entry();
        return functions.isEmpty() ? outline.sections.isEmpty() ? 0 : outline.sections.get(0).start() : functions.get(0).entry();
    }

    private int lastEntryUpTo(long address) {
        int low = 0, high = functions.size();
        while (low < high) {
            int middle = (low + high) >>> 1;
            if (Long.compareUnsigned(functions.get(middle).entry(), address) <= 0) low = middle + 1;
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
    Map<String, Long> linkable() {
        Map<String, Long> out = new HashMap<>();
        for (ProgramFunction function : functions) if (function.name() != null && isIdentifier(function.name())) out.put(function.name(), function.entry());
        return out;
    }

    private static boolean isIdentifier(String name) {
        if (name.isEmpty() || Character.isDigit(name.charAt(0))) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c != '_' && !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z')) return false;
        }
        return true;
    }
}
