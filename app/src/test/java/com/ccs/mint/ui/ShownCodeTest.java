package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** What the dialogs of the Decompile window take from the code on the screen. */
public final class ShownCodeTest {
    private static final String CODE = """
            /* Complete (calls) */
            struct point {
                int32_t x;
            };
            uint64_t scale_score(uint64_t a_x0, const char* text) {
                uint8_t v8;
                const char* name;
                struct point *next;
                uint32_t total = use(a_x0);
                v9 = v8 + 0x1;
                *v10 = v9;
                if (v9 != v11) return v11;
                return v12;
            }""";

    /** A parameter is edited with the signature. */
    @Test
    public void aParameterIsPartOfTheSignature() {
        assertEquals("uint64_t(uint64_t a_x0, const char* text)", ShownCode.prototype(CODE));
        assertTrue(ShownCode.isParameter(CODE, "a_x0"));
        assertTrue(ShownCode.isParameter(CODE, "text"));
        for (String other : new String[]{"a_x", "char", "uint64_t", "v8", "x", "scale_score"}) assertFalse(other, ShownCode.isParameter(CODE, other));
    }

    @Test
    public void aSignatureCanBeShort() {
        assertEquals("void(void)", ShownCode.prototype("void run(void) {\n}"));
        assertEquals("struct point*()", ShownCode.prototype("struct point* make() {\n}"));
        // The engine reads no functions as parameters, so such a signature is not offered.
        assertEquals("", ShownCode.prototype("void each(void (*done)(int32_t)) {\n}"));
        assertEquals("", ShownCode.prototype("/* no code */"));
        assertFalse(ShownCode.isParameter("/* no code */", "a_x0"));
    }

    /** Retyping starts from the type that the code shows, as in Ghidra. */
    @Test
    public void theCodeSaysTheTypeOfAVariable() {
        assertEquals("uint8_t", ShownCode.typeOf(CODE, "v8"));
        assertEquals("const char*", ShownCode.typeOf(CODE, "name"));
        assertEquals("struct point *", ShownCode.typeOf(CODE, "next"));
        assertEquals("uint32_t", ShownCode.typeOf(CODE, "total"));
        for (String other : new String[]{"v9", "v10", "v11", "v12", "a_x0", "scale_score"}) assertEquals(other, "", ShownCode.typeOf(CODE, other));
    }
}
