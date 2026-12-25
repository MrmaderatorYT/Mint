package com.ccs.mint.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class SourceMapTest {
    private static final String ANCHORS =
            "5 5 1004 1008\n5 5 1010 1014\n7 8 1008 100c\n5 8 1000 1018 block\n9 9 1000 1018 block\n";

    @Test
    public void instructionPrefersItsOwnLine() {
        final SourceMap map = SourceMap.parse(ANCHORS);
        assertTrue(map.linesFor(0x1004).exact);
        assertEquals("{5}", map.linesFor(0x1004).lines.toString());
        assertEquals("{5}", map.linesFor(0x1010).lines.toString());
        assertEquals("{7, 8}", map.linesFor(0x100b).lines.toString());
    }

    @Test
    public void unknownInstructionShowsEveryLineOfItsBlockAsInexact() {
        final SourceMap.Lines found = SourceMap.parse(ANCHORS).linesFor(0x1000);
        assertFalse(found.exact);
        assertEquals("{5, 6, 7, 8, 9}", found.lines.toString());
        assertTrue(SourceMap.parse(ANCHORS).linesFor(0x1018).lines.isEmpty());
    }

    @Test
    public void tapOpensTheStatementAndThenTheBlock() {
        final SourceMap.Row[] rows = SourceMap.parse(ANCHORS).rowsByLine(9);
        assertNull(rows[4]);
        assertEquals(0x1004, rows[5].start);
        assertEquals(0x1000, rows[6].start);
        assertFalse(rows[6].exact);
        assertEquals(0x1008, rows[8].start);
    }

    @Test
    public void addressesAreUnsignedAndDamagedRowsMapNothing() {
        final SourceMap map = SourceMap.parse("1 1 ffffffff80000000 ffffffff80000004\n2 1 0 8\n-1 3 0 8\nx 1 0 8\n1 1 0 8 other\n1 1 0\n\n");
        assertEquals("{1}", map.linesFor(0xffffffff80000002L).lines.toString());
        assertTrue(map.linesFor(4).lines.isEmpty());
        assertTrue(SourceMap.parse("").linesFor(0).lines.isEmpty());
    }

    @Test
    public void irLinesFollowTheInstructionOrItsBlock() {
        final String ir = "f  (3 machine insns -> 3 ir ops)\n  block 0 [0x1000..0x100c)\n   0x1000:\n    t0:8 = copy x0\n"
                + "    t1:8 = copy x1\n   0x1008:\n    return\n  block 1 [0x100c..0x1010)\n   0x100c:\n    return\n";
        assertEquals("{2, 3, 4}", SourceMap.irLines(ir, 0x1000).lines.toString());
        assertEquals("{5, 6}", SourceMap.irLines(ir, 0x1008).lines.toString());
        final SourceMap.Lines removed = SourceMap.irLines(ir, 0x1004);
        assertFalse(removed.exact);
        assertEquals("{1}", removed.lines.toString());
        assertTrue(SourceMap.irLines(ir, 0x2000).lines.isEmpty());
    }

    @Test
    public void aTapOnAnIrLineOpensItsInstructionAndOnAHeaderItsBlock() {
        final String ir = "f  (2 machine insns -> 2 ir ops)\n  block 0 [0x1000..0x1008)\n   0x1000:\n    t0:8 = copy x0\n\n   0x1004:\n    return\n";
        final SourceMap.Row[] rows = SourceMap.ofIr(ir, 0).rowsByLine(8);
        assertNull(rows[0]);
        assertEquals(0x1000, rows[1].start);
        assertEquals(0x1008, rows[1].end);
        assertEquals(0x1000, rows[3].start);
        assertEquals(0x1001, rows[3].end);
        assertEquals(0x1004, rows[6].start);
        assertNull(rows[7]);
    }

    @Test
    public void everyAddressCanBeShifted() {
        final String ir = "  block 0 [0xd0000000..0xd0000004)\n   0xd0000002:\n    return\n";
        final SourceMap shifted = SourceMap.ofIr(ir, 0x300000);
        assertEquals("{1, 2}", shifted.linesFor(0xd0300002L).lines.toString());
        assertFalse(shifted.linesFor(0xd0300000L).exact);
        assertTrue(shifted.linesFor(0xd0000002L).lines.isEmpty());
        assertEquals("{5}", SourceMap.parse(ANCHORS, 0x100).linesFor(0x1104).lines.toString());
        assertEquals(0x1100, SourceMap.parse(ANCHORS, 0x100).rowsByLine(9)[6].start);
    }
}
