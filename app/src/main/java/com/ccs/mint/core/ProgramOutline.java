package com.ccs.mint.core;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** The sections, symbols, bookmarks and types of a program, as {@link MintSession#outline} lists them. */
public final class ProgramOutline {
    /** An import that the file names without a place, or a program without an entry. */
    public static final long NO_ADDRESS = -1;

    public record Section(long start, long size, String permissions, String name) {
        public boolean contains(long address) { return address - start >= 0 && address - start < size; }
    }

    /** {@code origin} is the library of an import, the target of a forwarded export, and empty otherwise. */
    public record Symbol(long address, String name, String origin) {}

    public record Type(String kind, long size, String name, String declaration) {}

    public final List<Section> sections = new ArrayList<>();
    public final List<Symbol> imports = new ArrayList<>();
    public final List<Symbol> exports = new ArrayList<>();
    public final List<Symbol> forwards = new ArrayList<>();
    public final List<Symbol> labels = new ArrayList<>();
    public final List<Symbol> bookmarks = new ArrayList<>();
    public final List<Type> types = new ArrayList<>();
    /** Names the user gave, by address. The listing shows them in front of the instruction. */
    public final Map<Long, String> names = new HashMap<>();
    /**
     * Where the code of a function is that does not run on from its entry: the start and the end of each part, by
     * entry. For any other function the entry and the size say it.
     */
    public final Map<Long, long[]> pieces = new HashMap<>();
    /** How many rows of a kind the report left out. */
    public final Map<String, Long> omitted = new HashMap<>();
    public long entry = NO_ADDRESS;

    @NonNull
    public static ProgramOutline parse(@Nullable String report) {
        ProgramOutline out = new ProgramOutline();
        if (report == null) return out;
        for (String line : report.split("\n")) {
            String[] row = line.split("\t", -1);
            try {
                switch (row[0]) {
                    case "entry" -> out.entry = hex(row[1]);
                    case "section" -> out.sections.add(new Section(hex(row[1]), Long.parseUnsignedLong(row[2]), row[3], row[4]));
                    case "import" -> out.imports.add(new Symbol(row[1].isEmpty() ? NO_ADDRESS : hex(row[1]), row[3], row[2]));
                    case "export" -> out.exports.add(new Symbol(hex(row[1]), row[2], ""));
                    case "forward" -> out.forwards.add(new Symbol(NO_ADDRESS, row[1], row[2]));
                    case "label" -> out.labels.add(new Symbol(hex(row[1]), row[2], ""));
                    case "bookmark" -> out.bookmarks.add(new Symbol(hex(row[1]), row[2], ""));
                    case "name" -> out.names.put(hex(row[1]), row[2]);
                    case "piece" -> out.pieces.merge(hex(row[1]), new long[]{hex(row[2]), hex(row[3])}, ProgramOutline::join);
                    case "type" -> out.types.add(new Type(row[1], Long.parseUnsignedLong(row[2]), row[3], row[4]));
                    case "omitted" -> out.omitted.put(row[1], Long.parseUnsignedLong(row[2]));
                    default -> { }
                }
            } catch (NumberFormatException | ArrayIndexOutOfBoundsException ignored) {
                // A row this build does not understand says nothing about the others.
            }
        }
        return out;
    }

    private static long[] join(long[] first, long[] second) {
        long[] out = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, out, first.length, second.length);
        return out;
    }

    @Nullable
    public Section sectionAt(long address) {
        for (Section section : sections) if (section.contains(address)) return section;
        return null;
    }

    static long hex(String text) { return Long.parseUnsignedLong(text, 16); }
}
