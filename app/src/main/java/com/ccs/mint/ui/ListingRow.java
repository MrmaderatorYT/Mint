package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.ccs.mint.core.EntryReferences;
import com.ccs.mint.core.ProgramOutline;

import java.util.List;
import java.util.Locale;

/** One row of the Listing: an instruction or data, or a heading that belongs to the row after it. */
record ListingRow(Kind kind, long address, int size, String bytes, String text, String comment, long target) {
    enum Kind { SECTION, FUNCTION, LABEL, CODE, NOTE }

    static final long NO_TARGET = -1;

    boolean isHeading() { return kind != Kind.CODE; }

    boolean contains(long other) { return kind == Kind.CODE && Long.compareUnsigned(other - address, Math.max(1, size)) < 0; }

    long end() { return address + Math.max(1, size); }

    static ListingRow note(long address, String text) { return new ListingRow(Kind.NOTE, address, 0, "", text, "", NO_TARGET); }

    /** Adds one page of the native listing, with a heading in front of a section, a function and a label. */
    static void append(@NonNull List<ListingRow> out, @NonNull ProgramIndex index, int count, @NonNull long[] address, @NonNull int[] size,
                       @NonNull long[] target, @NonNull String[] text, @NonNull String[] comment) {
        for (int i = 0; i < count; i++) {
            long at = address[i];
            ProgramOutline.Section section = index.sectionStart(at);
            if (section != null) out.add(heading(Kind.SECTION, at, section.name(), String.format(Locale.US, "[0x%x - 0x%x]  %s",
                    section.start(), section.start() + section.size() - 1, section.permissions())));
            ProgramFunction function = index.entryAt(at);
            String label = function == null ? index.labelAt(at) : function.label();
            if (label != null) out.add(heading(function == null ? Kind.LABEL : Kind.FUNCTION, at, label, references(index.referencesTo(at))));
            String body = text[i] == null ? "" : text[i];
            int start = bytesEnd(body);
            String bytes = body.substring(0, start).trim();
            body = body.substring(start).trim();
            // The heading above already shows the name that the engine puts in front.
            if (label != null && body.startsWith(label + ":  ")) body = body.substring(label.length() + 3);
            out.add(new ListingRow(Kind.CODE, at, size[i], bytes, body, comment[i] == null ? "" : comment[i].trim(), target[i]));
        }
    }

    private static ListingRow heading(Kind kind, long address, String text, String comment) {
        return new ListingRow(kind, address, 0, "", text, comment, NO_TARGET);
    }

    /** {@code XREF[3]: 00001010(c), 00001044(j), …} */
    @NonNull
    static String references(@Nullable EntryReferences references) {
        if (references == null) return "";
        StringBuilder out = new StringBuilder("XREF[").append(references.count()).append("]: ");
        String gap = "";
        for (EntryReferences.Site site : references.sites()) {
            out.append(gap).append(TreeNode.hex(site.from())).append('(').append(site.kind()).append(')');
            gap = ", ";
        }
        return (references.count() > references.sites().size() ? out.append(", …") : out).toString();
    }

    /** Where the bytes of a row end: pairs of digits with a space after each, and two more spaces after the last. */
    static int bytesEnd(@NonNull String text) {
        int at = 0;
        while (at + 2 < text.length() && hex(text.charAt(at)) && hex(text.charAt(at + 1)) && text.charAt(at + 2) == ' ') at += 3;
        return at > 0 && text.startsWith("  ", at) ? at : 0;
    }

    private static boolean hex(char c) { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f'; }

    /** The first row at the address, headings included, or the row that holds it. -1 when neither is here. */
    static int indexOf(@NonNull List<ListingRow> rows, long address) {
        int low = 0, high = rows.size();
        while (low < high) {
            int middle = (low + high) >>> 1;
            if (Long.compareUnsigned(rows.get(middle).address, address) < 0) low = middle + 1;
            else high = middle;
        }
        if (low < rows.size() && rows.get(low).address == address) return low;
        return low > 0 && rows.get(low - 1).contains(address) ? low - 1 : -1;
    }

    /** The instruction or data at the address, past the headings in front of it. */
    static int codeIndexOf(@NonNull List<ListingRow> rows, long address) {
        int at = indexOf(rows, address);
        while (at >= 0 && at < rows.size() && rows.get(at).isHeading()) ++at;
        return at < rows.size() ? at : -1;
    }
}
