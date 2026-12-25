package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import com.ccs.mint.core.ProgramOutline;

import org.junit.Test;

import java.util.List;

/** Reads the reports of the engine into the entries of the tree windows. */
public final class ReportTreeTest {
    private static final ProgramFunction MAIN = new ProgramFunction(0x1000, 0x20, 8, "main"), HELPER = new ProgramFunction(0x2000, 0x20, 8, "helper");

    private static ProgramFunction functionAt(long address) {
        return address >= 0x1000 && address < 0x1020 ? MAIN : address >= 0x2000 && address < 0x2020 ? HELPER : null;
    }

    private static List<TreeNode> callees(String report, String parent) { return ReportTree.callees(report, parent, ReportTreeTest::functionAt); }

    @Test
    public void stringsKeepTheirAddressAndTheirSpaces() {
        List<TreeNode> strings = ReportTree.strings("/* 2 of 7 strings, 300 of 400 bytes shown */\n  00004000  Hello,  world\n  0000401000000000  /* a comment? */\n");
        assertEquals(2, strings.size());
        assertEquals("Hello,  world", strings.get(0).title);
        assertEquals(0x4000, strings.get(0).address);
        assertEquals("/* a comment? */", strings.get(1).title);
        assertEquals(0x401000000000L, strings.get(1).address);
    }

    @Test
    public void aReportThatStoppedNamesHowManyStringsThereAre() {
        assertEquals(7, ReportTree.allStrings("/* 2 of 7 strings, 300 of 400 bytes shown */\n  00004000  a\n"));
        assertEquals(-1, ReportTree.allStrings("/* 2 of 2 strings */\n  00004000  a\n"));
        assertEquals(-1, ReportTree.allStrings(""));
    }

    @Test
    public void aCallerIsListedOnceWithItsFirstCall() {
        String report = """
                /* called from 3 */
                  00002004  call       in helper
                  00002010  tail call  in helper
                  00001008  call       in main

                /* calls 1 */
                  00002000  helper
                """;
        List<TreeNode> callers = ReportTree.callers(report, "in/3000", ReportTreeTest::functionAt);
        assertEquals(2, callers.size());
        assertEquals("helper", callers.get(0).title);
        assertEquals("00002004 +1", callers.get(0).detail);
        assertEquals(0x2004, callers.get(0).address);
        assertTrue(callers.get(0).loads);
        assertEquals("main", callers.get(1).title);
        assertEquals("00001008", callers.get(1).detail);
    }

    @Test
    public void aCallerWithoutAnAddressLeadsNowhere() {
        List<TreeNode> callers = ReportTree.callers("/* called from 1 */\n  ????????  edge without a branch  in helper\n", "in/3000", ReportTreeTest::functionAt);
        assertEquals(1, callers.size());
        assertEquals("helper", callers.get(0).title);
        assertEquals("", callers.get(0).detail);
        assertEquals(TreeNode.NO_ADDRESS, callers.get(0).address);
        assertFalse(callers.get(0).loads);
    }

    @Test
    public void calleesAreOnlyThoseAfterTheirHeading() {
        String report = """
                /* called from 1 */
                  00001008  call       in main

                /* calls 2 */
                  00002000  helper
                  00005000  printf  (import)

                /* 3 indirect branch(es) with no known target */
                """;
        List<TreeNode> callees = callees(report, "out/3000");
        assertEquals(2, callees.size());
        assertEquals("helper", callees.get(0).title);
        assertSame(TreeNode.Kind.CALL_OUT, callees.get(0).kind);
        assertTrue(callees.get(0).loads);
        assertEquals("printf", callees.get(1).title);
        assertSame(TreeNode.Kind.IMPORT, callees.get(1).kind);
        assertFalse(callees.get(1).loads);
        assertEquals(3, ReportTree.unknownCallees(report));
        assertEquals(0, ReportTree.unknownCallees("/* calls 0 */\n"));
    }

    @Test
    public void aRecursiveCallIsNotOpenedAgain() {
        List<TreeNode> callees = callees("/* calls 2 */\n  00001000  main\n  00002000  helper\n", "out/00001000");
        assertEquals("main", callees.get(0).title);
        assertFalse(callees.get(0).loads);
        assertTrue(callees.get(1).loads);
        // One level deeper the same function is above as well.
        List<TreeNode> deeper = callees("/* calls 1 */\n  00001000  main\n", callees.get(1).id);
        assertFalse(deeper.get(0).loads);
    }

    @Test
    public void aRowThatTheEngineHasCutDoesNotSwallowTheNextOnes() {
        String name = "_ZN" + "9component".repeat(30);
        ProgramFunction longName = new ProgramFunction(0x3000, 4, 1, name);
        // A row has room for 191 characters, and a cut one loses the end of its line as well.
        String cut = ("  00003000  " + name).substring(0, 191), other = ("  00004000  " + name).substring(0, 191);
        List<TreeNode> callees = ReportTree.callees("/* calls 4 */\n" + cut + other + "  00002000  helper\n  00005000  printf  (import)\n",
                "out/9000", address -> address == 0x3000 ? longName : functionAt(address));
        assertEquals(4, callees.size());
        assertEquals(name, callees.get(0).title);
        assertEquals(0x4000, callees.get(1).address);
        // The index does not know this one, so the start of its name has to do.
        assertEquals(other.substring(12), callees.get(1).title);
        assertEquals("helper", callees.get(2).title);
        assertEquals("printf", callees.get(3).title);
    }

    @Test
    public void theTypesOfTheProgramFollowTheBuiltInOnes() {
        ProgramOutline outline = ProgramOutline.parse("type\tstruct\t8\tPacket\tPacket=struct{length:u32;flags:u32}\n");
        List<TreeNode> types = ReportTree.types("demo.elf", outline);
        assertEquals(2, types.size());
        assertEquals(ReportTree.BUILT_IN_TYPES, types.get(0).title);
        assertEquals("demo.elf", types.get(1).title);
        TreeNode packet = types.get(1).children.get(0);
        assertEquals("Packet", packet.title);
        assertEquals("struct  8", packet.detail);
        assertEquals("Packet=struct{length:u32;flags:u32}", ReportTree.typeOf(packet, outline).declaration());
        assertNull(ReportTree.typeOf(types.get(0).children.get(0), outline));
    }
}
