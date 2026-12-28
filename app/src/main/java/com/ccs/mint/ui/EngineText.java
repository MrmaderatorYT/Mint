package com.ccs.mint.ui;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.ccs.mint.R;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The labels and sentences of the engine in the language of the user. The engine writes them in English, and one list
 * has these texts while another has what the user reads instead. A text that neither has stays as it is.
 *
 * <p>In the first list {@code %s} stands for something that differs from report to report, {@code %x} for a decimal
 * number that people read as an address, and {@code %t} for another text of the list. The second list has {@code %s}
 * for each of them, in the same order.
 */
final class EngineText {
    /** A label and its number, which the report puts into two columns. */
    private static final Pattern ROW = Pattern.compile("^(\\S.*?) {2,}(\\S+(?: / \\d+)?)$");
    private static final Pattern PART = Pattern.compile("%[stx]");
    private static final String COMMENT = "/*", BETWEEN = "; ", NOTHING = "—";

    /** {@code fixed} is the longest text around the parts. Looking for it is much faster than the pattern. */
    private record Sentence(Pattern pattern, String fixed, char[] parts, String text) {}

    private final Map<String, String> labels = new HashMap<>();
    private final List<Sentence> sentences = new ArrayList<>();

    EngineText(@NonNull String[] source, @NonNull String[] texts) {
        for (int i = 0; i < source.length; ++i) {
            final Matcher part = PART.matcher(source[i]);
            final StringBuilder pattern = new StringBuilder(), kinds = new StringBuilder();
            String longest = "";
            int from = 0;
            while (true) {
                final boolean more = part.find();
                final String fixed = source[i].substring(from, more ? part.start() : source[i].length());
                if (fixed.length() > longest.length()) longest = fixed;
                pattern.append(Pattern.quote(fixed));
                if (!more) break;
                // What comes first is short, such as the word for the state in front of a reason that has colons too.
                pattern.append(kinds.length() == 0 ? "(.*?)" : "(.*)");
                kinds.append(source[i].charAt(part.start() + 1));
                from = part.end();
            }
            if (kinds.length() == 0) labels.put(source[i], texts[i]);
            else sentences.add(new Sentence(Pattern.compile(pattern.toString()), longest, kinds.toString().toCharArray(), texts[i]));
        }
    }

    @NonNull
    static EngineText of(@NonNull Context context) {
        return new EngineText(context.getResources().getStringArray(R.array.engine_text_source), context.getResources().getStringArray(R.array.engine_text));
    }

    /** A report: rows with a label and a number, whose columns stay straight, and sentences. */
    @NonNull
    String report(@NonNull String report) {
        final List<String[]> lines = new ArrayList<>();
        int name = 0, number = 0;
        for (String line : report.split("\n", -1)) {
            final Matcher row = ROW.matcher(line);
            final String label = row.matches() ? labels.get(row.group(1)) : null;
            if (label == null) {
                lines.add(new String[]{line(line)});
                continue;
            }
            lines.add(new String[]{label, row.group(2)});
            name = Math.max(name, label.length());
            number = Math.max(number, row.group(2).length());
        }
        final List<String> out = new ArrayList<>();
        for (String[] line : lines)
            out.add(line.length == 1 ? line[0] : line[0] + " ".repeat(name - line[0].length() + 2 + number - line[1].length()) + line[1]);
        return String.join("\n", out);
    }

    /** The comments in front of the code of a function. Every line stays in its place, because the instructions are linked by it. */
    @NonNull
    String comments(@NonNull String code) {
        final String[] lines = code.split("\n", -1);
        for (int i = 0; i < lines.length; ++i) if (lines[i].startsWith(COMMENT)) lines[i] = line(lines[i]);
        return String.join("\n", lines);
    }

    /** The first line of the code of a function. */
    @NonNull
    String heading(@NonNull String code) {
        final int end = code.indexOf('\n');
        return end < 0 ? line(code) : line(code.substring(0, end)) + code.substring(end);
    }

    /** A sentence of the engine, or several with a semicolon between them. */
    @NonNull
    String phrase(@NonNull String text) {
        final String whole = find(text);
        if (whole != null) return whole;
        if (!text.contains(BETWEEN)) return text;
        final String[] parts = text.split(BETWEEN, -1);
        for (int i = 0; i < parts.length; ++i) {
            final String part = find(parts[i]);
            if (part != null) parts[i] = part;
        }
        return String.join(BETWEEN, parts);
    }

    private String line(String line) {
        final String text = line.trim(), found = text.isEmpty() ? null : find(text);
        return found == null ? line : line.replace(text, found);
    }

    @Nullable
    private String find(String text) {
        final String label = labels.get(text);
        if (label != null) return label;
        for (Sentence sentence : sentences) {
            if (!text.contains(sentence.fixed)) continue;
            final Matcher found = sentence.pattern.matcher(text);
            if (!found.matches()) continue;
            final Object[] parts = new Object[sentence.parts.length];
            for (int i = 0; i < parts.length; ++i) parts[i] = part(sentence.parts[i], found.group(i + 1));
            return String.format(sentence.text, parts);
        }
        return null;
    }

    private String part(char kind, String value) {
        if (value == null || value.isEmpty()) return NOTHING;
        if (kind == 't') return phrase(value);
        try { return kind == 'x' ? "0x" + Long.toHexString(Long.parseUnsignedLong(value)) : value; }
        catch (NumberFormatException e) { return value; }
    }
}
