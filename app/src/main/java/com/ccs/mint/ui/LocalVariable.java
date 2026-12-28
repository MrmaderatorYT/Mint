package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.List;

/**
 * A variable of a function. {@code name} is what the code shows, and {@code savedName} what the user gave it, or
 * nothing. A new type is saved together with the saved name only, so that it does not turn a name that Mint made up
 * into one of the user.
 */
record LocalVariable(String identity, String name, String savedName, String type, String bytes, String storage) {
    private static final int FIELDS = 5;

    /** Reads the report of {@code MintSession.locals} and the saved edits of the same function. */
    @NonNull
    static List<LocalVariable> parse(@Nullable String report, @Nullable String saved) {
        final List<LocalVariable> out = new ArrayList<>();
        if (report == null) return out;
        for (String line : report.split("\n")) {
            final String[] fields = line.split("\t", -1);
            if (fields.length != FIELDS || fields[0].equals("identity")) continue;
            out.add(new LocalVariable(fields[0], fields[1], savedName(saved, fields[0], fields[1]), fields[2], fields[3], fields[4]));
        }
        return out;
    }

    /** An edit of an earlier version can have another identity. It is found by the name that it gave. */
    private static String savedName(@Nullable String saved, String identity, String name) {
        if (saved == null) return "";
        String same = "";
        for (String line : saved.split("\n")) {
            final String[] edit = line.split("\t", -1);
            if (edit.length != 3) continue;
            if (edit[0].equals(identity)) return edit[1];
            if (edit[1].equals(name)) same = name;
        }
        return same;
    }

    @Nullable
    static LocalVariable named(@NonNull List<LocalVariable> variables, @NonNull String name) {
        for (LocalVariable each : variables) if (!name.isEmpty() && each.name.equals(name)) return each;
        return null;
    }
}
