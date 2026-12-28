package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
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
    private static final Pattern TAB = Pattern.compile("Disasm|Pseudo-C|Xrefs|CFG|(?<!Defined )Strings|вкладк|\\btab\\b|«(Асемблер|Граф|Рядки|Функції)»");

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
        for (int text : new int[]{R.string.pane_disasm, R.string.lesson_workspace_reference, R.string.ws_layout_help, R.string.ws_close})
            assertEquals(text, WorkspaceLook.TABS.text(text));
    }

    @Test
    public void aTextThatNamesAViewHasItsOwnVersion() {
        assertEquals(R.string.window_listing, WorkspaceLook.GHIDRA.title(Pane.DISASM));
        assertEquals(R.string.window_decompile, WorkspaceLook.GHIDRA.title(Pane.C));
        assertEquals(R.string.ghidra_lesson_workspace_reference, WorkspaceLook.GHIDRA.text(R.string.lesson_workspace_reference));
        assertEquals(R.string.ws_close, WorkspaceLook.GHIDRA.text(R.string.ws_close));
    }

    /** A lesson that sends a person to a view must use the name that the view has on the screen. */
    @Test
    public void theLessonsNameTheWindowsOfEachLook() throws Exception {
        for (String language : new String[]{"values", "values-uk"}) {
            String[] tabs = array(language, "ghidra_strings", "lesson_view_names"), windows = array(language, "ghidra_strings", "ghidra_lesson_view_names");
            assertEquals(language, tabs.length, windows.length);
            int named = 0;
            for (String file : new String[]{"learn_basics", "learn_flow", "learn_data", "learn_guide_strings"})
                for (String text : items(language, file, null)) {
                    if (!TAB.matcher(text).find()) continue;
                    named++;
                    String own = LearnLesson.rename(text, tabs, windows);
                    assertFalse(language + ": " + own, TAB.matcher(own).find());
                }
            assertTrue(language + ": " + named, named >= LearnLesson.values().length);
            assertEquals(read("values", "ghidra_strings").keySet(), read(language, "ghidra_strings").keySet());
        }
    }

    @Test
    public void aNameThatWasPutInIsNotReplacedAgain() {
        assertEquals("b a b", LearnLesson.rename("a b a", new String[]{"a", "b"}, new String[]{"b", "a"}));
        assertEquals("Defined Strings", LearnLesson.rename("Strings", new String[]{"Strings"}, new String[]{"Defined Strings"}));
        assertThrows(IllegalArgumentException.class, () -> LearnLesson.rename("a", new String[]{"a"}, new String[0]));
    }

    private static String[] array(String language, String file, String name) throws Exception { return items(language, file, name).toArray(new String[0]); }

    /** The items of one array of a file, or of all when there is no name. */
    private static java.util.List<String> items(String language, String file, String name) throws Exception {
        java.util.List<String> out = new java.util.ArrayList<>();
        NodeList arrays = DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new File("src/main/res/" + language + "/" + file + ".xml")).getElementsByTagName("string-array");
        for (int i = 0; i < arrays.getLength(); ++i) {
            Element array = (Element) arrays.item(i);
            if (name != null && !name.equals(array.getAttribute("name"))) continue;
            NodeList items = array.getElementsByTagName("item");
            for (int j = 0; j < items.getLength(); ++j) out.add(items.item(j).getTextContent());
        }
        return out;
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
