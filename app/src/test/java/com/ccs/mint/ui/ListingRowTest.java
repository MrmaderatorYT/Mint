package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;

import com.ccs.mint.core.EntryReferences;
import com.ccs.mint.core.ProgramOutline;

import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

public class ListingRowTest {
    private static List<ListingRow> page() {
        ProgramIndex index = new ProgramIndex(List.of(new ProgramFunction(0x1000, 8, 2, "main")),
                ProgramOutline.parse("section\t1000\t16\tr-x\t.text\nlabel\t1008\ttable\nname\t100c\tcount\n"),
                EntryReferences.parse("1000\t7\t2000 c 1f00\t8930 *"), false);
        List<ListingRow> out = new ArrayList<>();
        ListingRow.append(out, index, 4, new long[]{0x1000, 0x1004, 0x1008, 0x100c}, new int[]{4, 4, 4, 1}, new long[]{0x3000, -1, -1, -1},
                new String[]{"94 00 08 00   main:  bl 0x3000", "c0 03 5f d6   ret", "01 00 00 00   u32 0x1", "7f   count:  db 0x7f"},
                new String[]{"puts", "", null, ""});
        return out;
    }

    @Test
    public void putsHeadingsInFrontOfTheirRow() {
        List<ListingRow> rows = page();
        assertEquals(List.of(ListingRow.Kind.SECTION, ListingRow.Kind.FUNCTION, ListingRow.Kind.CODE, ListingRow.Kind.CODE,
                ListingRow.Kind.LABEL, ListingRow.Kind.CODE, ListingRow.Kind.LABEL, ListingRow.Kind.CODE), rows.stream().map(ListingRow::kind).toList());
        assertEquals("[0x1000 - 0x100f]  r-x", rows.get(0).comment());
        assertEquals("XREF[7]: 00002000(c), 00008930(*), …", rows.get(1).comment());
        assertEquals(new ListingRow(ListingRow.Kind.CODE, 0x1000, 4, "94 00 08 00", "bl 0x3000", "puts", 0x3000), rows.get(2));
        assertEquals("db 0x7f", rows.get(7).text());
        assertEquals("7f", rows.get(7).bytes());
    }

    @Test
    public void findsRowsByAddress() {
        List<ListingRow> rows = page();
        assertEquals(0, ListingRow.indexOf(rows, 0x1000));
        assertEquals(2, ListingRow.codeIndexOf(rows, 0x1000));
        assertEquals(3, ListingRow.indexOf(rows, 0x1006));
        assertEquals(5, ListingRow.codeIndexOf(rows, 0x1009));
        assertEquals(-1, ListingRow.indexOf(rows, 0xfff));
        assertEquals(-1, ListingRow.codeIndexOf(rows, 0x100d));
        assertEquals(-1, ListingRow.codeIndexOf(List.of(), 0));
    }

    @Test
    public void tellsBytesFromTextThatLooksLikeThem() {
        assertEquals(0, ListingRow.bytesEnd("db 0x7f"));
        assertEquals(0, ListingRow.bytesEnd("add-int v0, v1"));
        assertEquals(3, ListingRow.bytesEnd("7f   db 0x7f"));
        assertEquals(0, ListingRow.bytesEnd(""));
    }
}
