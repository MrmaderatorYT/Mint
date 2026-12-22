package com.ccs.mint.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;

public class SourcePlaceTest {
    @Test
    public void rowsKeepUnmappedAndAmbiguousPlaces() {
        java.util.List<SourcePlace> places = SourcePlace.parse(
                "mapped\t12\t3\t/w/a.c\tcontent://tree\ta.c\nno-folder\t9\t0\t/w/b.c\t\t\nbroken\nunsafe-path\t4\t0\t../x.c\t\t\n");
        assertEquals(3, places.size());
        assertEquals("a.c", places.get(0).relative);
        assertNull(places.get(1).folder);
        assertNull(places.get(2).relative);
        assertTrue(SourcePlace.parse(null).isEmpty());
    }

    @Test
    public void componentsNeverClimb() {
        assertEquals(Arrays.asList("home", "me", "a.c"), SourcePlace.components("/home/./me//a.c"));
        assertEquals(Arrays.asList("src", "a.c"), SourcePlace.components("C:\\src\\a.c"));
        assertEquals(Arrays.asList("odd\\name.c"), SourcePlace.components("/odd\\name.c"));
        assertTrue(SourcePlace.components("/home/../etc/passwd").isEmpty());
    }

    @Test
    public void prefixIsWhatTheFolderReplaces() {
        assertEquals("/home/me", SourcePlace.prefix("/home/me/src/a.c", 2));
        assertEquals("/", SourcePlace.prefix("/src/a.c", 2));
        assertEquals("C:", SourcePlace.prefix("C:\\src\\a.c", 2));
        assertEquals(".", SourcePlace.prefix("src/a.c", 2));
    }

    @Test
    public void excerptStaysInsideTheFile() {
        assertEquals("  1  a\n▶ 2  b\n", SourcePlace.excerpt("a\nb", 2, 3));
        assertEquals("", SourcePlace.excerpt("a\nb", 7, 3));
    }
}
