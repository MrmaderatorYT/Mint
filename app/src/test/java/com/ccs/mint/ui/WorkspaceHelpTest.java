package com.ccs.mint.ui;

import org.junit.Test;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.xml.parsers.DocumentBuilderFactory;

import static org.junit.Assert.*;

public final class WorkspaceHelpTest {
    private static final List<String> LOCALES = List.of("values", "values-uk");
    private static final List<String> PARTS = List.of("help_topics", "help_bodies", "help_examples", "help_explanations");

    private static Path resources(String locale) {
        Path root = Path.of("").toAbsolutePath();
        while (root != null && !Files.isDirectory(root.resolve("app/src/main/res"))) root = root.getParent();
        assertNotNull("Could not locate app resources", root);
        return root.resolve("app/src/main/res").resolve(locale);
    }

    private static NodeList elements(Path file, String tag) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file.toFile()).getElementsByTagName(tag);
    }

    private static Map<String, String[]> content(String locale) throws Exception {
        Map<String, String[]> result = new HashMap<>();
        NodeList arrays = elements(resources(locale).resolve("help.xml"), "string-array");
        for (int i = 0; i < arrays.getLength(); i++) {
            Element array = (Element) arrays.item(i);
            NodeList items = array.getElementsByTagName("item");
            String[] entries = new String[items.getLength()];
            for (int j = 0; j < entries.length; j++) entries[j] = items.item(j).getTextContent().trim();
            result.put(array.getAttribute("name"), entries);
        }
        return result;
    }

    @Test public void everyHelpTopicIsReachableOnce() throws Exception {
        int count = content("values").get("help_topics").length;
        boolean[] seen = new boolean[count];
        for (int[] group : WorkspaceHelp.GROUPS) {
            assertTrue(group.length > 0);
            for (int topic : group) {
                assertTrue(topic >= 0 && topic < count);
                assertFalse("Duplicate help topic " + topic, seen[topic]);
                seen[topic] = true;
            }
        }
        for (int i = 0; i < count; ++i) assertTrue("Missing topic " + i, seen[i]);
        for (String locale : LOCALES) {
            Map<String, String[]> help = content(locale);
            for (String part : PARTS) {
                assertEquals(locale + " " + part, count, help.get(part).length);
                for (String value : help.get(part)) {
                    String text = value.replace("\"", "").strip().toLowerCase(Locale.ROOT);
                    assertFalse(text.isEmpty() || text.contains("not implemented") || text.contains("не реалізовано"));
                }
            }
        }
    }

    @Test public void guidanceNamesTheControlsInItsOwnLocale() throws Exception {
        for (String locale : LOCALES) {
            Map<String, String[]> help = content(locale);
            Map<String, String> labels = new HashMap<>();
            for (String file : List.of("workspace_strings", "welcome_strings", "patch_dialog_strings", "strings", "learn_guide_strings")) {
                NodeList strings = elements(resources(locale).resolve(file + ".xml"), "string");
                for (int i = 0; i < strings.getLength(); i++) {
                    Element item = (Element) strings.item(i);
                    labels.put(item.getAttribute("name"), item.getTextContent());
                }
            }
            routes(help, labels, 0, "welcome_open", "learn_title", "learn_open", "pane_functions", "welcome_import_options");
            routes(help, labels, 14, "ws_discard_cache", "ws_pseudo_export", "ws_export_patched");
            routes(help, labels, 18, "ws_plugin_list_commands", "ws_plugin_run_isolated", "ws_plugin_unload");
            routes(help, labels, 20, "ws_decompile_why_partial", "ws_decompile_details", "pane_disasm", "pane_ir");
            routes(help, labels, 21, "ws_provenance", "ws_abi_storage");
            routes(help, labels, 22, "welcome_saved", "ws_backup", "ws_restore");
            routes(help, labels, 23, "patch_status_complete", "patch_status_partial", "patch_status_unsupported",
                    "patch_status_budget", "patch_status_error", "patch_status_cancelled", "ws_reanalyze");
        }
    }

    private static void routes(Map<String, String[]> help, Map<String, String> labels, int topic, String... ids) {
        StringBuilder page = new StringBuilder();
        for (String part : PARTS) page.append(help.get(part)[topic]).append('\n');
        for (String id : ids) {
            assertNotNull(id, labels.get(id));
            assertTrue("Topic " + topic + " missing " + labels.get(id), page.indexOf(labels.get(id)) >= 0);
        }
    }
}
