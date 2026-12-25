package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import com.ccs.mint.core.ProgramOutline;

import org.junit.Test;

import java.util.List;
import java.util.Map;

/** Which function an address belongs to, and what the addresses of a DEX file mean. */
public final class ProgramIndexTest {
    private static final List<ProgramFunction> FUNCTIONS = List.of(new ProgramFunction(0x1000, 0x18, 6, "parted"),
            new ProgramFunction(0x1020, 0x10, 4, "other"), new ProgramFunction(0x1040, 0x10, 4, "sharing"));

    private static ProgramIndex pieces(String... rows) {
        return new ProgramIndex(FUNCTIONS, ProgramOutline.parse(String.join("\n", rows).replace(' ', '\t')), Map.of(), false);
    }

    private static String at(ProgramIndex index, long address, long reading) {
        ProgramFunction function = index.functionAt(address, reading);
        return function == null ? null : function.name();
    }

    @Test
    public void codeOfOneFunctionCanBeInSeveralPlaces() {
        ProgramIndex index = pieces("piece 1000 1000 1010", "piece 1000 2000 2008");
        assertEquals("parted", index.functionAt(0x100c).name());
        assertEquals("parted", index.functionAt(0x2004).name());
        // The size alone would have put this address into the first function.
        assertNull(index.functionAt(0x1014));
        assertEquals("other", index.functionAt(0x1024).name());
        assertNull(index.functionAt(0x2008));
    }

    @Test
    public void sharedCodeBelongsToTheFunctionThatIsBeingRead() {
        ProgramIndex index = pieces("piece 1000 1000 1010", "piece 1000 2000 2010", "piece 1040 1040 1050", "piece 1040 2008 2010");
        assertEquals("parted", at(index, 0x200c, 0x1000));
        assertEquals("sharing", at(index, 0x200c, 0x1040));
        // Nobody reads any of the two, so the piece that starts nearest decides.
        assertEquals("sharing", at(index, 0x200c, 0x1020));
        assertEquals("parted", at(index, 0x2004, 0x1040));
        assertEquals("sharing", at(index, 0x200c, ProgramIndex.NO_ENTRY));
    }

    @Test
    public void anEntryInsideOfAnotherFunctionBelongsToBoth() {
        ProgramIndex index = pieces("piece 1000 1000 1030");
        assertEquals("other", at(index, 0x1020, ProgramIndex.NO_ENTRY));
        assertEquals("parted", at(index, 0x1020, 0x1000));
        assertEquals("other", at(index, 0x1020, 0x1020));
    }

    @Test
    public void aLongFunctionIsFoundBehindManyShortOnes() {
        List<ProgramFunction> functions = new java.util.ArrayList<>(List.of(new ProgramFunction(0x1000, 0x10000, 9, "long")));
        for (int i = 1; i <= 500; i++) functions.add(new ProgramFunction(0x1000 + i * 16, 4, 1, "short" + i));
        ProgramIndex index = new ProgramIndex(functions, new ProgramOutline(), Map.of(), false);
        assertEquals("long", index.functionAt(0x1000 + 500 * 16 + 8).name());
        assertEquals("short500", index.functionAt(0x1000 + 500 * 16 + 2).name());
        assertEquals("long", index.functionAt(0x10fff).name());
        assertNull(index.functionAt(0x11000));
    }

    @Test
    public void addressesAreUnsigned() {
        ProgramIndex index = new ProgramIndex(List.of(new ProgramFunction(0xffffffff80000000L, 8, 2, "high"), new ProgramFunction(0x1000, 8, 2, "low")),
                new ProgramOutline(), Map.of(), false);
        assertEquals("low", index.functions.get(0).name());
        assertEquals("high", index.functionAt(0xffffffff80000004L).name());
        assertEquals("high", index.next(0x1000).name());
        assertEquals("low", index.previous(0xffffffff80000000L).name());
    }

    @Test
    public void onlyMethodsWithCodeHaveAddressesInADexFile() {
        ProgramIndex index = new ProgramIndex(List.of(new ProgramFunction(0xd0000000L, 0, 0, "named"), new ProgramFunction(0xd0100000L, 8, 3, "first"),
                new ProgramFunction(0xd0200000L, 0, 0, "abstract"), new ProgramFunction(0xd0300000L, 4, 2, "second")), new ProgramOutline(), Map.of(), true);
        assertEquals(0xd0300002L, index.target(0xd0300002L));
        // A call leads to another method, unless its code is not in this file.
        assertEquals(0xd0100000L, index.target(0xd0100000L));
        assertEquals(ListingRow.NO_TARGET, index.target(0xd0200000L));
        assertEquals(ListingRow.NO_TARGET, index.target(0xd0000000L));
        // Behind the end of a method there is nothing, and the number of a text or a field is not an address.
        assertEquals(ListingRow.NO_TARGET, index.target(0xd0300004L));
        assertEquals(ListingRow.NO_TARGET, index.target(0x2f6));
        // Methods without code have no rows, so the Listing goes past them.
        assertEquals("second", index.next(0xd0100000L).name());
        assertEquals("first", index.previous(0xd0300000L).name());
        assertNull(index.previous(0xd0100000L));
        assertEquals("second", index.continues(0xd0100004L).name());
        assertEquals(0xd0100000L, index.start());
    }

    @Test
    public void aNativeProgramHasRealAddresses() {
        ProgramIndex index = pieces();
        assertEquals(0x2f6, index.target(0x2f6));
        assertNull(index.continues(0x1000));
    }
}
