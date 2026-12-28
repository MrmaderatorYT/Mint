package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import androidx.annotation.NonNull;

import com.ccs.mint.core.ProgramOutline;

import org.junit.Test;

import java.util.List;
import java.util.Map;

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

    /** The engine writes a text as C does, also one of 16-bit characters, and says behind a very long one how much is missing. */
    @Test
    public void aTextStaysAsTheEngineWritesIt() {
        String report = "/* strings in this image */\n\n/* .rodata */\n  00004000  u\"Привіт\"\n  00004010  \"two\\nlines\" /* and 12 more characters */\n\n/* 2 of 2 */\n";
        List<TreeNode> strings = ReportTree.strings(report);
        assertEquals(2, strings.size());
        assertEquals("u\"Привіт\"", strings.get(0).title);
        assertEquals("\"two\\nlines\" /* and 12 more characters */", strings.get(1).title);
        assertEquals(-1, ReportTree.allStrings(report));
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
        List<TreeNode> types = ReportTree.types("demo.elf", outline, "Built-in types");
        assertEquals(2, types.size());
        assertEquals("Built-in types", types.get(0).title);
        assertEquals(ReportTree.BUILT_IN_TYPES, types.get(0).id);
        assertEquals("demo.elf", types.get(1).title);
        TreeNode packet = types.get(1).children.get(0);
        assertEquals("Packet", packet.title);
        assertEquals("struct  8", packet.detail);
        assertEquals("Packet=struct{length:u32;flags:u32}", ReportTree.typeOf(packet, outline).declaration());
        assertNull(ReportTree.typeOf(types.get(0).children.get(0), outline));
    }

    private static final ReportTree.InFile IN_FILE = new ReportTree.InFile("yes", "partly", "no");
    /** The report about the example library, as the engine writes it. */
    private static final String MEMORY = """
            Format: ELF64 | arm64 | revision 0
            Data byte order: little-endian
            mode=full functions=16 reason=full native discovery
            Derived references: lazy / not built; groups updated=0
            0\tseg1 [0x0, 0x760) r-- | file-backed 1888 / 1888 bytes
            4760\tseg2 [0x4760, 0x4920) r-x | file-backed 448 / 448 bytes
            8920\tseg3 [0x8920, 0x9000) rw- | file-backed 448 / 1760 bytes
            """;
    private static final ProgramOutline SECTIONS = ProgramOutline.parse(String.join("\n", "section\t588\t72\tr--\t.rodata",
            "section\t4760\t344\tr-x\t.text", "section\t48c0\t96\tr-x\t.plt", "section\t8920\t448\trw-\t.dynamic", "section\t8ae0\t1312\trw-\t.bss"));

    private static String row(TreeNode node) { return node.title + ' ' + node.detail.replace('\t', ' '); }
    private static List<String> rows(TreeNode node) { return node.children.stream().map(ReportTreeTest::row).toList(); }

    @Test
    public void theMemoryMapHasTheSectionsUnderTheirBlocks() {
        List<TreeNode> blocks = ReportTree.memory(MEMORY, SECTIONS, IN_FILE).blocks();
        assertEquals(List.of("seg1 00000000 0000075f 0x760 r-- yes", "seg2 00004760 0000491f 0x1c0 r-x yes", "seg3 00008920 00008fff 0x6e0 rw- partly"),
                blocks.stream().map(ReportTreeTest::row).toList());
        assertEquals(List.of(".text 00004760 000048b7 0x158 r-x yes", ".plt 000048c0 0000491f 0x60 r-x yes"), rows(blocks.get(1)));
        assertEquals(List.of(".dynamic 00008920 00008adf 0x1c0 rw- yes", ".bss 00008ae0 00008fff 0x520 rw- no"), rows(blocks.get(2)));
        assertEquals(0x48c0, blocks.get(1).children.get(1).address);
        assertEquals("ELF64, arm64, little-endian", ReportTree.format(MEMORY));
        assertNull(ReportTree.patchedParts(MEMORY));
    }

    /** A PE file has one block for each section, and both have the same name. */
    @Test
    public void aSectionThatIsTheWholeBlockIsNotListedTwice() {
        String report = "Format: PE32+ | x86-64 | revision 0\nData byte order: little-endian\n"
                + "140001000\t.text [0x140001000, 0x140001200) r-x | file-backed 512 / 512 bytes\n"
                + "140003000\t.data [0x140003000, 0x140003008) rw- | file-backed 0 / 8 bytes\n";
        List<TreeNode> blocks = ReportTree.memory(report, ProgramOutline.parse("section\t140001000\t512\tr-x\t.text\nsection\t140003000\t8\trw-\t.data"), IN_FILE).blocks();
        assertEquals(List.of(".text 140001000 1400011ff 0x200 r-x yes", ".data 140003000 140003007 0x8 rw- no"), blocks.stream().map(ReportTreeTest::row).toList());
        assertFalse(blocks.get(0).isFolder());
    }

    @Test
    public void anAddressIsInItsSectionOrInItsClosedBlock() {
        ReportTree.Memory memory = ReportTree.memory(MEMORY, SECTIONS, IN_FILE);
        assertEquals(".text", memory.at(0x4848, block -> true).title);
        assertEquals("seg2", memory.at(0x4848, block -> false).title);
        // Between two sections there are bytes that belong to none.
        assertEquals("seg2", memory.at(0x48b8, block -> true).title);
        assertEquals("seg3", memory.at(0x8fff, block -> false).title);
        assertNull(memory.at(0x9000, block -> true));
        assertNull(memory.at(0x2000, block -> true));
    }

    @Test
    public void aPatchOfTheHeaderIsNamedUnderTheMap() {
        String report = "Format: ELF64 | arm64 | revision 1\nData byte order: little-endian\nPatched bytes land in original-container metadata (not re-read): ELF-header section-table\n"
                + "Header patch: entry point, segment layout, section list and table counts are still the original file's\nmode=full functions=16 reason=x\n";
        assertEquals("ELF-header section-table", ReportTree.patchedParts(report));
        assertTrue(ReportTree.memory(report, SECTIONS, IN_FILE).blocks().isEmpty());
        assertNull(ReportTree.format("The report failed"));
    }

    private static final ReportTree.WriteTexts TEXTS = new ReportTree.WriteTexts() {
        @NonNull @Override public String register(@NonNull String name) { return "through " + name; }
        @NonNull @Override public String computed(@NonNull String number) { return "computed " + number; }
        @NonNull @Override public String unplaced(@NonNull String count) { return "unplaced " + count; }
        @NonNull @Override public String writers(@NonNull String count) { return "writers " + count; }
        @NonNull @Override public String busiest(int shown) { return "busiest " + shown; }
        @NonNull @Override public String covered(@NonNull String first, @NonNull String all) { return "covered " + first + " of " + all; }
        @NonNull @Override public String failed(@NonNull String count) { return "failed " + count; }
    };

    private static ProgramIndex index(ProgramFunction... functions) {
        return new ProgramIndex(List.of(functions), ProgramOutline.parse("label\t9010\tcounter"), Map.of(), false);
    }

    @Test
    public void writesAreGroupedByTheirPointer() {
        String report = """
                /* memory written by this function */

                  via x0 — 3 slots, 16 bytes
                    +0        8  ##### 3
                    +8        4  ##    1
                    +12       4  ##    1

                  absolute 0x9000 — 2 slots, 5 bytes
                    +0        4  #     1
                    +16       1  #     1

                  absolute 0x9010 — 1 slots, 8 bytes
                    +0        8  ##### 2

                  via sp — 1 slots, 8 bytes
                    -16       8  #     1

                  via value 14 — 1 slots, 1 bytes
                    +0        1  #     1

                  2 stores used a run-time index and could not be placed.
                """;
        List<TreeNode> writes = ReportTree.writes(report, "00001000", index(), TEXTS);
        assertEquals(List.of("through x0 16 5", "0x00009000 5 2", "counter 8 2", "through sp 8 1", "computed 14 1 1", "unplaced 2 "),
                writes.stream().map(ReportTreeTest::row).toList());
        assertEquals(List.of("+0x0 8 3", "+0x8 4 1", "+0xc 4 1"), rows(writes.get(0)));
        assertEquals(List.of("0x00009000 4 1", "counter 1 1"), rows(writes.get(1)));
        assertEquals(0x9010, writes.get(1).children.get(1).address);
        // One value at one address needs no folder.
        assertNull(writes.get(2).children);
        assertEquals(0x9010, writes.get(2).address);
        assertEquals(List.of("-0x10 8 1"), rows(writes.get(3)));
        assertEquals(TreeNode.NO_ADDRESS, writes.get(3).children.get(0).address);
        assertSame(TreeNode.Kind.NOTE, writes.get(5).kind);
    }

    @Test
    public void aFunctionWithoutPlacedWritesHasNoTable() {
        assertEquals(List.of(), ReportTree.writes("This function writes no memory.\n", "00001000", index(), TEXTS));
        List<TreeNode> writes = ReportTree.writes("This function's 7 writes all use run-time indices, so none could be placed.\n", "00001000", index(), TEXTS);
        assertEquals(List.of("unplaced 7 "), writes.stream().map(ReportTreeTest::row).toList());
        assertEquals("unplaced 1", ReportTree.writes("\n  1 store used a run-time index and could not be placed.\n", "00001000", index(), TEXTS).get(0).title);
    }

    @Test
    public void theBusiestWritersLeadToTheirFunctions() {
        String longName = "component::Window::repaintEverything()";
        ProgramIndex names = index(MAIN, HELPER, new ProgramFunction(0x3000, 4, 1, longName), new ProgramFunction(0x4000, 4, 1, null),
                new ProgramFunction(0x5000, 4, 1, "twice"), new ProgramFunction(0x6000, 4, 1, "twice"));
        String report = "/* what this program writes */\n\nfunctions that write                  30\nstore sites                          120\nbytes written per pass               900\n\n/* busiest writers */\n"
                + String.format("  %-26.26s %4d sites %6d B\n", longName, 30, 240) + String.format("  %-26.26s %4d sites %6d B\n", "main", 12, 96)
                + String.format("  %-26.26s %4d sites %6d B\n", "sub_4000", 9, 72) + String.format("  %-26.26s %4d sites %6d B\n", "twice", 1, 8)
                + "\nOpen a function to see the byte offsets it writes.\n\n/* covers the first 1500 of 4000 functions */\n/* 2 function(s) failed to lift */\n";
        List<TreeNode> writers = ReportTree.writers(report, names, TEXTS);
        assertEquals(List.of("writers 30 900 120", "busiest 4 ", "covered 1500 of 4000 ", "failed 2 "), writers.stream().map(ReportTreeTest::row).toList());
        List<TreeNode> functions = writers.get(0).children;
        assertEquals(List.of(longName + " 240 30", "main 96 12", "sub_4000 72 9", "twice 8 1"), functions.stream().map(ReportTreeTest::row).toList());
        assertEquals(List.of(0x3000L, 0x1000L, 0x4000L, TreeNode.NO_ADDRESS), functions.stream().map(node -> node.address).toList());
        assertEquals(List.of(), ReportTree.writers("/* what this program writes */\n\nfunctions that write                   0\n\nNo function in this program writes memory.\n", names, TEXTS));
    }
}
