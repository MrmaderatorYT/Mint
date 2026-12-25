package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.ccs.mint.R;

import org.junit.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;

import javax.xml.parsers.DocumentBuilderFactory;

/** The help of the look with the windows of Ghidra. {@link WorkspaceHelpTest} is about that of the tabs. */
public final class GhidraHelpTest {
    private static final int TOPICS = 25;

    @Test
    public void everyTopicIsReachableOnce() {
        boolean[] seen = new boolean[TOPICS];
        for (int[] group : WorkspaceHelp.GHIDRA_GROUPS) {
            assertTrue(group.length > 0);
            for (int topic : group) {
                assertFalse("Duplicate help topic " + topic, seen[topic]);
                seen[topic] = true;
            }
        }
        for (int i = 0; i < seen.length; ++i) assertTrue("Missing topic " + i, seen[i]);
    }

    /** The button in the title of a window opens the topic about it, which starts with the name on the screen. */
    @Test
    public void everyWindowHasATopicOfItsOwn() throws Exception {
        assertEquals(GhidraWindows.COUNT, WorkspaceHelp.WINDOW_TOPICS.length);
        assertEquals(GhidraWindows.COUNT, IntStream.of(WorkspaceHelp.WINDOW_TOPICS).distinct().count());
        for (String language : new String[]{"values", "values-uk"}) {
            Map<Integer, String> names = names(language);
            List<String> topics = items(language, "ghidra_help_topics"), bodies = items(language, "ghidra_help_bodies");
            for (int pane = 0; pane < GhidraWindows.COUNT; ++pane) {
                int topic = WorkspaceHelp.WINDOW_TOPICS[pane];
                String name = names.get(GhidraWindows.TITLES[pane]);
                assertTrue(topics.get(topic) + " explains " + name, topics.get(topic).startsWith(name + ": "));
                // What it is and what it is for come first, whatever else the topic has.
                assertTrue(name, bodies.get(topic).startsWith(language.equals("values") ? "# What it is\\n" : "# Що це\\n"));
                assertTrue(name, bodies.get(topic).contains(language.equals("values") ? "\\n\\n# What it is for\\n" : "\\n\\n# Навіщо\\n"));
            }
        }
    }

    /** A person who knows a window by its name in Ghidra, from a book or a video, finds it in the translation. */
    @Test
    public void theTranslationGivesTheNamesOfGhidra() throws Exception {
        Map<Integer, String> names = names("values"), translated = names("values-uk");
        List<String> bodies = items("values-uk", "ghidra_help_bodies"), examples = items("values-uk", "ghidra_help_examples");
        String table = examples.get(20).replaceAll(" +", " ");
        for (int pane = 0; pane < GhidraWindows.COUNT; ++pane) {
            if (pane == Pane.IR) continue;
            String name = names.get(GhidraWindows.TITLES[pane]);
            assertTrue(name, bodies.get(WorkspaceHelp.WINDOW_TOPICS[pane]).contains(name));
            if (pane != Pane.WRITES) assertTrue(name, table.contains(name + ' ' + translated.get(GhidraWindows.TITLES[pane]) + "\\n"));
        }
    }

    /** A dialog takes the title, the text, the example and its explanation from four lists. */
    @Test
    public void everyTopicIsWrittenInBothLanguages() throws Exception {
        for (String language : new String[]{"values", "values-uk"}) {
            Map<String, Integer> lengths = new HashMap<>();
            NodeList lists = read(language, "ghidra_help", "string-array");
            for (int i = 0; i < lists.getLength(); ++i) {
                Element list = (Element) lists.item(i);
                NodeList items = list.getElementsByTagName("item");
                for (int at = 0; at < items.getLength(); ++at)
                    assertFalse(language + ' ' + list.getAttribute("name") + ' ' + at, items.item(at).getTextContent().trim().isEmpty());
                lengths.put(list.getAttribute("name"), items.getLength());
            }
            assertEquals(4, lengths.size());
            lengths.forEach((name, length) -> assertEquals(language + ' ' + name, Integer.valueOf(TOPICS), length));
        }
    }

    /** The examples write a key after the name of its action, and an action without a key alone. */
    @Test
    public void theExamplesNameTheKeysOfTheActions() throws Exception {
        for (String language : new String[]{"values", "values-uk"}) {
            Map<Integer, String> names = names(language);
            NodeList lists = read(language, "ghidra_help", "string-array");
            int found = 0;
            for (int i = 0; i < lists.getLength(); ++i) {
                if (!((Element) lists.item(i)).getAttribute("name").equals("ghidra_help_examples")) continue;
                for (String line : lists.item(i).getTextContent().replace("\"", "\\n").split("\\\\n"))
                    for (GhidraAction action : GhidraAction.values()) {
                        String name = names.get(action.label);
                        if (!line.equals(name) && !line.startsWith(name + "  ")) continue;
                        // "L, in Decompile" is "L у Decompile" in the other language.
                        assertEquals(language + ": " + line, action.shortcut(), line.substring(name.length()).trim().split(",? (in|у) ")[0]);
                        found++;
                    }
            }
            assertTrue(language + ' ' + found, found > 30);
        }
    }

    /** The page for people who come from Ghidra is read outside of the app, where nobody would notice an old key. */
    @Test
    public void theDocumentationListsEveryKey() throws Exception {
        Map<Integer, String> names = names("values");
        List<String> keys = new ArrayList<>();
        for (GhidraAction.Menu menu : GhidraAction.Menu.values())
            for (GhidraAction action : menu.withKeys())
                keys.add("| " + names.get(action.label) + " | " + names.get(menu.label) + " | `" + action.shortcut() + '`' + (action.isForCode() ? " in Decompile" : "") + " |");
        String page = new String(Files.readAllBytes(new File("../docs/user/from-ghidra.md").toPath()), StandardCharsets.UTF_8);
        List<String> listed = new ArrayList<>();
        for (String line : page.substring(page.indexOf("| Action | Menu | Key |")).split("\n")) {
            if (!line.startsWith("|")) break;
            listed.add(line);
        }
        assertEquals(keys, listed.subList(2, listed.size()));
        for (int window : GhidraWindows.TITLES) assertTrue(names.get(window), page.contains("**" + names.get(window)));
    }

    private static List<String> items(String language, String name) throws Exception {
        NodeList lists = read(language, "ghidra_help", "string-array");
        List<String> out = new ArrayList<>();
        for (int i = 0; i < lists.getLength(); ++i) {
            if (!((Element) lists.item(i)).getAttribute("name").equals(name)) continue;
            NodeList items = ((Element) lists.item(i)).getElementsByTagName("item");
            for (int at = 0; at < items.getLength(); ++at) out.add(items.item(at).getTextContent());
        }
        return out;
    }

    private static NodeList read(String language, String file, String kind) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new File("src/main/res/" + language + "/" + file + ".xml")).getElementsByTagName(kind);
    }

    /** The texts of a language by their numbers in {@link R.string}. */
    private static Map<Integer, String> names(String language) throws Exception {
        Map<String, String> texts = new HashMap<>();
        for (String file : new String[]{"strings", "workspace_strings", "ghidra_strings"}) {
            NodeList list = read(language, file, "string");
            for (int i = 0; i < list.getLength(); ++i) texts.put(((Element) list.item(i)).getAttribute("name"), list.item(i).getTextContent());
        }
        Map<Integer, String> out = new HashMap<>();
        for (Field field : R.string.class.getFields()) if (texts.containsKey(field.getName())) out.put(field.getInt(null), texts.get(field.getName()));
        return out;
    }
}
