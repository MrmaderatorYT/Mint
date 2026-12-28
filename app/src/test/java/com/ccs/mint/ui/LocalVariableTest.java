package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.List;

/** The variable that a person renames or retypes in the Decompile window. */
public final class LocalVariableTest {
    private static final String REPORT = """
            identity\tname\ttype\tbytes\tstorage
            stack:-8:4\ttotal\tu32\t4\tstack -8
            value:12:8\tv12\t\t8\tregister x8
            value:13:8\tcount\tu64\t8\tregister x9
            """;

    @Test
    public void readsTheVariablesOfAFunction() {
        List<LocalVariable> variables = LocalVariable.parse(REPORT, "");
        assertEquals(3, variables.size());
        assertEquals(new LocalVariable("stack:-8:4", "total", "", "u32", "4", "stack -8"), variables.get(0));
        assertEquals(variables.get(1), LocalVariable.named(variables, "v12"));
        assertNull(LocalVariable.named(variables, "a_x0"));
        assertNull(LocalVariable.named(variables, ""));
    }

    /** Retyping saves the name again, so a name that Mint made up must not be taken for one of the user. */
    @Test
    public void onlyANameOfTheUserIsSavedAgain() {
        String saved = "MINTLOC1\nstack:-8:4\ttotal\tu32\nvalue:13:8\t\tu64\n";
        List<LocalVariable> variables = LocalVariable.parse(REPORT, saved);
        assertEquals("total", LocalVariable.named(variables, "total").savedName());
        assertEquals("", LocalVariable.named(variables, "v12").savedName());
        assertEquals("", LocalVariable.named(variables, "count").savedName());
        // The identity of an earlier analysis: the name is still that of the user.
        assertEquals("count", LocalVariable.named(LocalVariable.parse(REPORT, "MINTLOC1\nvalue:7:8\tcount\tu64\n"), "count").savedName());
    }

    @Test
    public void aReportWithoutVariablesIsEmpty() {
        assertEquals(List.of(), LocalVariable.parse(null, null));
        assertEquals(List.of(), LocalVariable.parse("/* no locals */", null));
        assertEquals(List.of(), LocalVariable.parse("identity\tname\ttype\tbytes\tstorage\n", ""));
    }

    @Test
    public void aKeywordIsNoName() {
        for (String name : new String[]{"v1", "a_x0", "_start", "scale_score"}) assertTrue(name, Highlighter.isName(name));
        for (String other : new String[]{"", "0x3", "3u", "return", "if", "uint64_t", "void"}) assertFalse(other, Highlighter.isName(other));
    }
}
