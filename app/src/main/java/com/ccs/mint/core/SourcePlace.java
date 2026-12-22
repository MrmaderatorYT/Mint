package com.ccs.mint.core;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.List;

/**
 * One source line that debug data gives for an address. Several places for one address mean that
 * the debug data disagrees; none of them is more certain than another.
 */
public final class SourcePlace {
    /** Path as the compiler recorded it. Untrusted text: it is shown, never opened. */
    public final String file;
    /** 0 for code the compiler made without a source line. */
    public final int line;
    /** The folder the user chose for this path, or null. */
    @Nullable public final String folder;
    /** Path inside {@link #folder}, without {@code ..}. */
    @Nullable public final String relative;

    private SourcePlace(String file, int line, @Nullable String folder, @Nullable String relative) {
        this.file = file;
        this.line = line;
        this.folder = folder;
        this.relative = relative;
    }

    /** Rows of {@code state line column file folder relative}, separated by tabs. */
    @NonNull
    public static List<SourcePlace> parse(@Nullable String text) {
        List<SourcePlace> places = new ArrayList<>();
        if (text == null) return places;
        for (String row : text.split("\n")) {
            String[] parts = row.split("\t", -1);
            if (parts.length != 6) continue;
            try {
                boolean mapped = "mapped".equals(parts[0]);
                places.add(new SourcePlace(parts[3], Integer.parseInt(parts[1]),
                        mapped ? parts[4] : null, mapped ? parts[5] : null));
            } catch (NumberFormatException ignored) {
                // A line above the int range has no text to show.
            }
        }
        return places;
    }

    /** Path components without the drive, {@code .} and empty parts; empty for a path with {@code ..}. */
    @NonNull
    public static List<String> components(@NonNull String path) {
        List<String> parts = new ArrayList<>();
        boolean windows = path.matches("(?s)[A-Za-z]:.*") || path.startsWith("\\\\") || path.indexOf('/') < 0;
        for (String part : path.split(windows ? "[/\\\\]+" : "/+")) {
            if ("..".equals(part)) return new ArrayList<>();
            if (!part.isEmpty() && !".".equals(part) && !(windows && part.endsWith(":"))) parts.add(part);
        }
        return parts;
    }

    /**
     * The recorded prefix that a chosen folder stands for, when the last {@code matched}
     * components of the recorded path were found in that folder. {@code .} is a relative path
     * that was found whole.
     */
    @NonNull
    public static String prefix(@NonNull String path, int matched) {
        int end = path.length();
        for (int count = 0; count < matched; count++) {
            while (end > 0 && separator(path, end - 1)) end--;
            while (end > 0 && !separator(path, end - 1)) end--;
        }
        while (end > 1 && separator(path, end - 1) && !separator(path, end - 2)) end--;
        return end == 0 ? "." : path.substring(0, end);
    }

    private static boolean separator(String path, int at) {
        char c = path.charAt(at);
        return c == '/' || c == '\\';
    }

    /** Numbered lines around {@code line}; the wanted one starts with an arrow. */
    @NonNull
    public static String excerpt(@NonNull String text, int line, int context) {
        String[] lines = text.split("\r?\n", -1);
        if (line < 1 || line > lines.length) return "";
        StringBuilder out = new StringBuilder();
        for (int n = Math.max(1, line - context); n <= Math.min(lines.length, line + context); n++)
            out.append(n == line ? "▶ " : "  ").append(n).append("  ").append(lines[n - 1]).append('\n');
        return out.toString();
    }
}
