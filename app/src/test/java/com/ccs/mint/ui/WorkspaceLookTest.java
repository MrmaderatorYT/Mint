package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import com.ccs.mint.R;

import org.junit.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.File;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

import javax.xml.parsers.DocumentBuilderFactory;

/** The looks of the workspace and the names that they give to the same views. */
public final class WorkspaceLookTest {
    /** What the tabs are called. The other look says Listing, Decompile, Function Graph, Defined Strings and XREF. */
    private static final Pattern TAB = Pattern.compile("Disasm|Pseudo-C|Xrefs|CFG|(?<!Defined )Strings|вкладк|\\btab\\b");

    @Test
    public void theTabsStayUntilTheUserTakesAnotherLook() {
        assertSame(WorkspaceLook.TABS, WorkspaceLook.named(null));
        assertSame(WorkspaceLook.TABS, WorkspaceLook.named(""));
        assertSame(WorkspaceLook.TABS, WorkspaceLook.named("a look of a later version"));
        assertSame(WorkspaceLook.TABS, WorkspaceLook.named("tabs"));
        assertSame(WorkspaceLook.GHIDRA, WorkspaceLook.named("ghidra"));
    }

    @Test
    public void theTabsKeepTheirNamesAndTexts() {
        for (int pane = 0; pane < Pane.TITLES.length; ++pane) assertEquals(Pane.TITLES[pane], WorkspaceLook.TABS.title(pane));
        for (int text : new int[]{R.string.pane_disasm, R.string.lesson_branch_second, R.string.ws_layout_help, R.string.ws_close})
            assertEquals(text, WorkspaceLook.TABS.text(text));
    }

    @Test
    public void aTextThatNamesAViewHasItsOwnVersion() {
        assertEquals(R.string.window_listing, WorkspaceLook.GHIDRA.title(Pane.DISASM));
        assertEquals(R.string.window_decompile, WorkspaceLook.GHIDRA.title(Pane.C));
        assertEquals(R.string.ghidra_lesson_branch_second, WorkspaceLook.GHIDRA.text(R.string.lesson_branch_second));
        assertEquals(R.string.ws_close, WorkspaceLook.GHIDRA.text(R.string.ws_close));
    }

    /** A lesson that sends a person to a view must use the name that the view has on the screen. */
    @Test
    public void theLessonsNameTheWindowsOfEachLook() throws Exception {
        for (String language : new String[]{"values", "values-uk"}) {
            Map<String, String> tabs = read(language, "learn_guide_strings"), windows = read(language, "ghidra_strings");
            int named = 0;
            for (Map.Entry<String, String> lesson : tabs.entrySet()) {
                if (!TAB.matcher(lesson.getValue()).find()) continue;
                named++;
                String own = windows.get("ghidra_" + lesson.getKey());
                assertNotNull(language + ": " + lesson.getKey() + " names a tab", own);
                assertFalse(own, TAB.matcher(own).find());
            }
            assertTrue(named > 5);
            assertEquals(read("values", "ghidra_strings").keySet(), windows.keySet());
        }
    }

    private static Map<String, String> read(String language, String file) throws Exception {
        Map<String, String> out = new HashMap<>();
        for (String kind : new String[]{"string", "plurals"}) {
            NodeList texts = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                    .parse(new File("src/main/res/" + language + "/" + file + ".xml")).getElementsByTagName(kind);
            for (int i = 0; i < texts.getLength(); ++i) out.put(((Element) texts.item(i)).getAttribute("name"), texts.item(i).getTextContent());
        }
        return out;
    }
}
