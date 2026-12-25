package com.ccs.mint.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import android.view.KeyEvent;

import org.junit.Test;

import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** The menus, the toolbar and the keys of the workspace. */
public final class GhidraActionTest {
    @Test
    public void allActionsAreReachableExactlyOnce() {
        Set<GhidraAction> seen = EnumSet.noneOf(GhidraAction.class);
        for (GhidraAction.Menu menu : GhidraAction.Menu.values()) {
            assertTrue(menu + " is empty", menu.groups.length > 0);
            for (GhidraAction[] group : menu.groups) {
                assertTrue(menu + " has an empty group", group.length > 0);
                for (GhidraAction action : group) assertTrue("Duplicate action " + action, seen.add(action));
            }
        }
        assertEquals(EnumSet.allOf(GhidraAction.class), seen);
    }

    @Test
    public void noTwoActionsOfOnePlaceHaveTheSameKey() {
        Map<String, GhidraAction> keys = new HashMap<>();
        for (GhidraAction action : GhidraAction.values()) {
            if (action.key == 0) {
                assertEquals("", action.shortcut());
                continue;
            }
            GhidraAction other = keys.put(action.key + "/" + action.modifiers + "/" + action.isForCode(), action);
            assertNull(action + " has the key of " + other, other);
            assertSame(action, GhidraAction.forKey(action.key, action.modifiers, action.isForCode()));
        }
        assertTrue(keys.size() > 10);
    }

    /** In Ghidra, too, L names the address in the Listing and the variable in the Decompiler. */
    @Test
    public void theDecompileWindowHasKeysOfItsOwn() {
        assertSame(GhidraAction.EDIT_LABEL, GhidraAction.forKey(KeyEvent.KEYCODE_L, 0, false));
        assertSame(GhidraAction.RENAME_VARIABLE, GhidraAction.forKey(KeyEvent.KEYCODE_L, 0, true));
        assertNull(GhidraAction.forKey(KeyEvent.KEYCODE_L, KeyEvent.META_CTRL_ON, false));
        assertSame(GhidraAction.RETYPE_VARIABLE, GhidraAction.forKey(KeyEvent.KEYCODE_L, KeyEvent.META_CTRL_ON, true));
        // Every other key means the same there.
        for (GhidraAction action : GhidraAction.values())
            if (action.key != 0 && action != GhidraAction.EDIT_LABEL && !action.isForCode())
                assertSame(action, GhidraAction.forKey(action.key, action.modifiers, true));
    }

    /** A person who comes from Ghidra uses these without a look at the menus. */
    @Test
    public void theKeysAreThoseOfGhidra() {
        assertEquals("G", GhidraAction.GO_TO.shortcut());
        assertEquals("L", GhidraAction.EDIT_LABEL.shortcut());
        assertEquals(";", GhidraAction.SET_COMMENT.shortcut());
        assertEquals("F", GhidraAction.CREATE_FUNCTION.shortcut());
        assertEquals("T", GhidraAction.DATA_TYPE.shortcut());
        assertEquals("A", GhidraAction.AUTO_ANALYZE.shortcut());
        assertEquals("S", GhidraAction.SEARCH_MEMORY.shortcut());
        assertEquals("I", GhidraAction.IMPORT_FILE.shortcut());
        assertEquals("O", GhidraAction.EXPORT_PROGRAM.shortcut());
        assertEquals("Ctrl+Z", GhidraAction.UNDO.shortcut());
        assertEquals("Ctrl+Shift+Z", GhidraAction.REDO.shortcut());
        assertEquals("Ctrl+D", GhidraAction.BOOKMARK.shortcut());
        assertEquals("L", GhidraAction.RENAME_VARIABLE.shortcut());
        assertEquals("Ctrl+L", GhidraAction.RETYPE_VARIABLE.shortcut());
        assertEquals("Shift+[", GhidraAction.CREATE_STRUCTURE.shortcut());
        assertEquals("Ctrl+E", GhidraAction.SHOW_DECOMPILE.shortcut());
        assertEquals("Ctrl+Shift+E", GhidraAction.SEARCH_TEXT.shortcut());
        assertEquals("Ctrl+B", GhidraAction.SHOW_BOOKMARKS.shortcut());
        assertEquals("Ctrl+Shift+G", GhidraAction.PATCH_INSTRUCTION.shortcut());
        assertEquals("Alt+Left", GhidraAction.PREVIOUS_LOCATION.shortcut());
        assertEquals("Alt+Right", GhidraAction.NEXT_LOCATION.shortcut());
        assertEquals("Ctrl+Up", GhidraAction.PREVIOUS_FUNCTION.shortcut());
        assertEquals("Ctrl+Down", GhidraAction.NEXT_FUNCTION.shortcut());
        assertEquals("F1", GhidraAction.HELP_CONTENTS.shortcut());
        // Ghidra has these without a key.
        assertEquals("", GhidraAction.REFERENCES.shortcut());
        assertEquals("", GhidraAction.EDIT_SIGNATURE.shortcut());
    }

    @Test
    public void aKeyNeedsExactlyItsModifiers() {
        // A keyboard reports which of the two Ctrl keys is down, besides Ctrl itself.
        assertSame(GhidraAction.UNDO, GhidraAction.forKey(KeyEvent.KEYCODE_Z, KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON, false));
        assertSame(GhidraAction.UNDO, GhidraAction.forKey(KeyEvent.KEYCODE_Z, KeyEvent.META_CTRL_ON | KeyEvent.META_CAPS_LOCK_ON, false));
        assertSame(GhidraAction.GO_TO, GhidraAction.forKey(KeyEvent.KEYCODE_G, KeyEvent.META_NUM_LOCK_ON, false));
        assertNull(GhidraAction.forKey(KeyEvent.KEYCODE_Z, 0, false));
        assertNull(GhidraAction.forKey(KeyEvent.KEYCODE_G, KeyEvent.META_CTRL_ON, false));
        assertNull(GhidraAction.forKey(KeyEvent.KEYCODE_G, KeyEvent.META_META_ON, false));
        assertNull(GhidraAction.forKey(KeyEvent.KEYCODE_ENTER, 0, false));
        assertNull(GhidraAction.forKey(KeyEvent.KEYCODE_UNKNOWN, 0, false));
    }

    @Test
    public void everyWindowOpensFromTheWindowMenu() {
        Set<Integer> panes = new HashSet<>();
        for (GhidraAction[] group : GhidraAction.Menu.WINDOW.groups) for (GhidraAction action : group) if (action.pane >= 0) panes.add(action.pane);
        for (int pane = 0; pane < GhidraWindows.TITLES.length; ++pane) assertTrue("No menu item opens the window " + pane, panes.contains(pane));
        assertEquals(GhidraWindows.TITLES.length, panes.size());
        for (GhidraAction action : GhidraAction.values()) if (action.pane >= 0) assertEquals(GhidraWindows.TITLES[action.pane], action.label);
    }

    @Test
    public void theToolbarAndTheContextMenuRepeatActionsOfTheMenus() {
        Set<GhidraAction> tools = EnumSet.noneOf(GhidraAction.class);
        for (GhidraAction.Tool[] group : GhidraAction.TOOLBAR) for (GhidraAction.Tool tool : group) {
            assertNotNull(tool.action());
            assertTrue("Duplicate tool " + tool.action(), tools.add(tool.action()));
        }
        Set<GhidraAction> address = EnumSet.noneOf(GhidraAction.class);
        for (GhidraAction[] group : GhidraAction.ADDRESS) assertTrue(address.addAll(Arrays.asList(group)));
        assertEquals(9, address.size());
    }
}
