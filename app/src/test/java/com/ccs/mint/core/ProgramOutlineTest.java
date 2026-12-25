package com.ccs.mint.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.List;
import java.util.Map;

public class ProgramOutlineTest {
    @Test
    public void readsEveryKindOfRow() {
        ProgramOutline outline = ProgramOutline.parse(String.join("\n", "entry\t1000", "section\t1000\t512\tr-x\t.text",
                "import\t4910\tlibc.so\tmemcmp", "import\t\t\tlost", "export\t1000\tmain", "forward\tsleep\tKERNEL32.Sleep",
                "label\t2000\ttable", "name\t1004\tloop", "bookmark\t1000\tread this", "type\tstruct\t8\tPair\tPair=struct{a:u32;b:u32}",
                "omitted\tlabel\t12", ""));
        assertEquals(0x1000, outline.entry);
        assertEquals(new ProgramOutline.Section(0x1000, 512, "r-x", ".text"), outline.sectionAt(0x11ff));
        assertNull(outline.sectionAt(0x1200));
        assertEquals(List.of(new ProgramOutline.Symbol(0x4910, "memcmp", "libc.so"),
                new ProgramOutline.Symbol(ProgramOutline.NO_ADDRESS, "lost", "")), outline.imports);
        assertEquals("KERNEL32.Sleep", outline.forwards.get(0).origin());
        assertEquals("loop", outline.names.get(0x1004L));
        assertEquals("read this", outline.bookmarks.get(0).name());
        assertEquals(new ProgramOutline.Type("struct", 8, "Pair", "Pair=struct{a:u32;b:u32}"), outline.types.get(0));
        assertEquals(Long.valueOf(12), outline.omitted.get("label"));
        assertEquals(1, outline.labels.size());
    }

    @Test
    public void readsAddressesAboveTheSignedRange() {
        ProgramOutline outline = ProgramOutline.parse("section\tffffffffff600000\t4096\tr-x\t[vsyscall]\n");
        assertTrue(outline.sections.get(0).contains(0xffffffffff600fffL));
        assertNull(outline.sectionAt(0xffffffffff601000L));
        assertNull(outline.sectionAt(0));
    }

    @Test
    public void skipsRowsItDoesNotUnderstand() {
        ProgramOutline outline = ProgramOutline.parse("future\t1\nsection\tzz\t1\tr\tbad\nexport\t10\nexport\t20\tgood\n");
        assertEquals(List.of(new ProgramOutline.Symbol(0x20, "good", "")), outline.exports);
        assertTrue(outline.sections.isEmpty());
        assertEquals(ProgramOutline.NO_ADDRESS, outline.entry);
        assertTrue(ProgramOutline.parse(null).exports.isEmpty());
    }

    @Test
    public void readsReferencesToEntries() {
        Map<Long, EntryReferences> all = EntryReferences.parse("1000\t9\t2000 c 1f00\t2004 j 1f00\t8930 *\nbad row\n1100\tx\n");
        assertEquals(1, all.size());
        assertEquals(new EntryReferences(9, List.of(new EntryReferences.Site(0x2000, 'c'), new EntryReferences.Site(0x2004, 'j'),
                new EntryReferences.Site(0x8930, '*'))), all.get(0x1000L));
    }
}
