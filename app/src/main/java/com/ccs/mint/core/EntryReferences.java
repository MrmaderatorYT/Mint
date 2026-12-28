package com.ccs.mint.core;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** How many places refer to a function, and the first of them. */
public record EntryReferences(long count, List<Site> sites) {
    /** {@code kind} is c for a call, j for a jump and * for a pointer in the data, which has no caller. */
    public record Site(long from, char kind) {}

    /** Reads {@link MintSession#entryReferences()} into one record per function entry. */
    @NonNull
    public static Map<Long, EntryReferences> parse(@Nullable String report) {
        Map<Long, EntryReferences> out = new HashMap<>();
        if (report == null) return out;
        for (String line : report.split("\n")) {
            String[] row = line.split("\t");
            if (row.length < 2) continue;
            try {
                List<Site> sites = new ArrayList<>(row.length - 2);
                for (int i = 2; i < row.length; i++) {
                    int space = row[i].indexOf(' ');
                    sites.add(new Site(ProgramOutline.hex(row[i].substring(0, space)), row[i].charAt(space + 1)));
                }
                out.put(ProgramOutline.hex(row[0]), new EntryReferences(Long.parseLong(row[1]), sites));
            } catch (NumberFormatException | StringIndexOutOfBoundsException ignored) {
                // A damaged row only loses its own heading.
            }
        }
        return out;
    }
}
