package com.ccs.mint.ui;

import static android.view.KeyEvent.*;

import android.view.KeyEvent;

import androidx.annotation.DrawableRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;

import com.ccs.mint.R;

import java.util.ArrayList;
import java.util.List;

/** Everything the menus offer. The names, the places and the keys are those of Ghidra's CodeBrowser. */
enum GhidraAction {
    IMPORT_FILE(R.string.menu_import_file, KEYCODE_I, 0),
    LOAD_DEBUG(R.string.menu_load_debug),
    SAVE_PROJECT(R.string.menu_save_project, KEYCODE_S, META_CTRL_ON),
    SHARE_PROJECT(R.string.menu_share_project),
    EXPORT_PROGRAM(R.string.menu_export_program, KEYCODE_O, 0),
    EXPORT_C(R.string.menu_export_c),
    ARCHIVE_PROJECT(R.string.menu_archive_project),
    RESTORE_PROJECT(R.string.menu_restore_project),
    CLOSE_PROGRAM(R.string.menu_close_program),

    UNDO(R.string.menu_undo, KEYCODE_Z, META_CTRL_ON),
    REDO(R.string.menu_redo, KEYCODE_Z, META_CTRL_ON | META_SHIFT_ON),
    // The next ones work on the current address, like the context menu of the Listing.
    EDIT_LABEL(R.string.menu_edit_label, KEYCODE_L, 0),
    SET_COMMENT(R.string.menu_set_comment, KEYCODE_SEMICOLON, 0),
    BOOKMARK(R.string.menu_bookmark, KEYCODE_D, META_CTRL_ON),
    CREATE_FUNCTION(R.string.menu_create_function, KEYCODE_F, 0),
    EDIT_SIGNATURE(R.string.menu_edit_signature),
    DATA_TYPE(R.string.menu_data_type, KEYCODE_T, 0),
    PATCH_INSTRUCTION(R.string.menu_patch_instruction, KEYCODE_G, META_CTRL_ON | META_SHIFT_ON),
    PATCH_BYTES(R.string.menu_patch_bytes),
    RENAME_VARIABLE(R.string.menu_rename_variable, KEYCODE_L, 0),
    RETYPE_VARIABLE(R.string.menu_retype_variable, KEYCODE_L, META_CTRL_ON),
    LOCAL_VARIABLES(R.string.menu_local_variables),
    CREATE_STRUCTURE(R.string.menu_create_structure, KEYCODE_LEFT_BRACKET, META_SHIFT_ON),
    LOOK(R.string.menu_look),
    SETTINGS(R.string.settings_title),

    AUTO_ANALYZE(R.string.menu_auto_analyze, KEYCODE_A, 0),
    ANALYZE_AGAIN(R.string.ws_discard_cache),
    RTTI(R.string.ws_rtti),
    DWARF(R.string.ws_dwarf),
    PROTOTYPES(R.string.ws_prototype_constraints),
    ABI_STORAGE(R.string.ws_abi_storage),
    PROVENANCE(R.string.ws_provenance),

    GRAPH_FLOW(R.string.menu_graph_flow),
    GRAPH_CALLS(R.string.menu_graph_calls),

    GO_TO(R.string.menu_go_to, KEYCODE_G, 0),
    PREVIOUS_LOCATION(R.string.menu_previous_location, KEYCODE_DPAD_LEFT, META_ALT_ON),
    NEXT_LOCATION(R.string.menu_next_location, KEYCODE_DPAD_RIGHT, META_ALT_ON),
    PREVIOUS_FUNCTION(R.string.menu_previous_function, KEYCODE_DPAD_UP, META_CTRL_ON),
    NEXT_FUNCTION(R.string.menu_next_function, KEYCODE_DPAD_DOWN, META_CTRL_ON),
    PROGRAM_START(R.string.menu_program_start),
    SOURCE_LINE(R.string.menu_source_line),

    SEARCH_TEXT(R.string.menu_search_text, KEYCODE_E, META_CTRL_ON | META_SHIFT_ON),
    SEARCH_MEMORY(R.string.menu_search_memory, KEYCODE_S, 0),
    SEARCH_STRINGS(R.string.menu_search_strings),
    REFERENCES(R.string.menu_references),

    VERSION_TRACKING(R.string.menu_version_tracking),
    DEBUGGER(R.string.ws_debugger),
    PLUGINS(R.string.ws_plugins),

    SHOW_BOOKMARKS(R.string.window_bookmarks, Pane.BOOKMARKS, KEYCODE_B, META_CTRL_ON),
    SHOW_CONSOLE(R.string.window_console, Pane.LOG, 0, 0),
    SHOW_TYPES(R.string.window_types, Pane.TYPES, 0, 0),
    SHOW_DECOMPILE(R.string.window_decompile, Pane.C, KEYCODE_E, META_CTRL_ON),
    SHOW_STRINGS(R.string.window_strings, Pane.STRINGS, 0, 0),
    SHOW_CALL_TREES(R.string.window_call_trees, Pane.XREFS, 0, 0),
    SHOW_GRAPH(R.string.window_graph, Pane.GRAPH, 0, 0),
    SHOW_IR(R.string.window_ir, Pane.IR, 0, 0),
    SHOW_LISTING(R.string.window_listing, Pane.DISASM, 0, 0),
    SHOW_MEMORY_MAP(R.string.window_memory_map, Pane.MEMORY, 0, 0),
    SHOW_PROGRAM_TREES(R.string.window_program_trees, Pane.SECTIONS, 0, 0),
    SCRIPT_MANAGER(R.string.menu_script_manager),
    SHOW_SYMBOL_TREE(R.string.window_symbol_tree, Pane.FUNCTIONS, 0, 0),
    SHOW_WRITES(R.string.window_writes, Pane.WRITES, 0, 0),
    RESET_LAYOUT(R.string.menu_reset_layout),

    HELP_WINDOW(R.string.menu_help_window, KEYCODE_F1, 0),
    HELP_CONTENTS(R.string.menu_help_contents),
    HELP_GHIDRA(R.string.menu_help_ghidra),
    HELP_SHORTCUTS(R.string.menu_help_shortcuts),
    SUPPORT(R.string.menu_help_support),
    FEEDBACK(R.string.beta_feedback),
    PATREON(R.string.support_mint),
    ABOUT(R.string.licences);

    /** The menu bar from left to right. A line separates the groups of a menu. */
    enum Menu {
        FILE(R.string.menu_file, new GhidraAction[][]{{IMPORT_FILE, LOAD_DEBUG}, {SAVE_PROJECT, SHARE_PROJECT}, {EXPORT_PROGRAM, EXPORT_C},
                {ARCHIVE_PROJECT, RESTORE_PROJECT}, {CLOSE_PROGRAM}}),
        EDIT(R.string.ws_group_edit, new GhidraAction[][]{{UNDO, REDO}, {EDIT_LABEL, SET_COMMENT, BOOKMARK},
                {CREATE_FUNCTION, EDIT_SIGNATURE, DATA_TYPE}, {PATCH_INSTRUCTION, PATCH_BYTES},
                {RENAME_VARIABLE, RETYPE_VARIABLE, LOCAL_VARIABLES, CREATE_STRUCTURE}, {LOOK, SETTINGS}}),
        ANALYSIS(R.string.menu_analysis, new GhidraAction[][]{{AUTO_ANALYZE, ANALYZE_AGAIN}, {RTTI, DWARF, PROTOTYPES, ABI_STORAGE, PROVENANCE}}),
        GRAPH(R.string.menu_graph, new GhidraAction[][]{{GRAPH_FLOW, GRAPH_CALLS}}),
        NAVIGATION(R.string.menu_navigation, new GhidraAction[][]{{GO_TO}, {PREVIOUS_LOCATION, NEXT_LOCATION},
                {PREVIOUS_FUNCTION, NEXT_FUNCTION}, {PROGRAM_START, SOURCE_LINE}}),
        SEARCH(R.string.menu_search, new GhidraAction[][]{{SEARCH_TEXT, SEARCH_MEMORY, SEARCH_STRINGS}, {REFERENCES}}),
        TOOLS(R.string.menu_tools, new GhidraAction[][]{{VERSION_TRACKING, DEBUGGER, PLUGINS}}),
        WINDOW(R.string.menu_window, new GhidraAction[][]{{SHOW_BOOKMARKS, SHOW_CONSOLE, SHOW_TYPES, SHOW_DECOMPILE, SHOW_STRINGS,
                SHOW_CALL_TREES, SHOW_GRAPH, SHOW_IR, SHOW_LISTING, SHOW_MEMORY_MAP, SHOW_PROGRAM_TREES, SCRIPT_MANAGER, SHOW_SYMBOL_TREE, SHOW_WRITES},
                {RESET_LAYOUT}}),
        HELP(R.string.menu_help, new GhidraAction[][]{{HELP_WINDOW, HELP_CONTENTS, HELP_GHIDRA, HELP_SHORTCUTS}, {SUPPORT, FEEDBACK, PATREON}, {ABOUT}});

        @StringRes final int label;
        final GhidraAction[][] groups;

        Menu(@StringRes int label, GhidraAction[][] groups) {
            this.label = label;
            this.groups = groups;
        }

        /** The actions of the menu that a key starts. */
        @NonNull
        List<GhidraAction> withKeys() {
            List<GhidraAction> out = new ArrayList<>();
            for (GhidraAction[] group : groups) for (GhidraAction action : group) if (action.key != 0) out.add(action);
            return out;
        }
    }

    /** What a long press on a row of the Listing offers besides the row's own target. */
    static final GhidraAction[][] ADDRESS = {{EDIT_LABEL, SET_COMMENT, BOOKMARK}, {CREATE_FUNCTION, EDIT_SIGNATURE, DATA_TYPE},
            {PATCH_INSTRUCTION, PATCH_BYTES}, {REFERENCES}};

    /** A button of the toolbar. */
    record Tool(GhidraAction action, @DrawableRes int icon) {}

    static final Tool[][] TOOLBAR = {
            {new Tool(UNDO, R.drawable.ic_undo), new Tool(REDO, R.drawable.ic_redo)},
            {new Tool(PREVIOUS_LOCATION, R.drawable.ic_location_previous), new Tool(NEXT_LOCATION, R.drawable.ic_location_next)},
            {new Tool(GO_TO, R.drawable.ic_go_to), new Tool(SEARCH_TEXT, R.drawable.ic_search)},
            {new Tool(PREVIOUS_FUNCTION, R.drawable.ic_function_previous), new Tool(NEXT_FUNCTION, R.drawable.ic_function_next)},
            {new Tool(SHOW_DECOMPILE, R.drawable.ic_decompile), new Tool(SHOW_GRAPH, R.drawable.ic_graph),
                    new Tool(SHOW_MEMORY_MAP, R.drawable.ic_memory), new Tool(SCRIPT_MANAGER, R.drawable.ic_script)}};

    @StringRes final int label;
    /** The window that the action opens, or -1. */
    final int pane;
    /** 0 when no key starts the action. */
    final int key;
    final int modifiers;

    GhidraAction(@StringRes int label) { this(label, -1, 0, 0); }
    GhidraAction(@StringRes int label, int key, int modifiers) { this(label, -1, key, modifiers); }

    GhidraAction(@StringRes int label, int pane, int key, int modifiers) {
        this.label = label;
        this.pane = pane;
        this.key = key;
        this.modifiers = modifiers;
    }

    /** True for an action on the word under the caret of the Decompile window. Its key works only there. */
    boolean isForCode() { return this == RENAME_VARIABLE || this == RETYPE_VARIABLE; }

    /**
     * The action of a key, or null. {@code meta} is that of a {@link KeyEvent}. In the code of the Decompile window
     * L renames what is under the caret, and anywhere else it names the address.
     */
    @Nullable
    static GhidraAction forKey(int key, int meta, boolean inCode) {
        int pressed = (meta & META_CTRL_MASK) != 0 ? META_CTRL_ON : 0;
        if ((meta & META_SHIFT_MASK) != 0) pressed |= META_SHIFT_ON;
        if ((meta & META_ALT_MASK) != 0) pressed |= META_ALT_ON;
        if ((meta & META_META_MASK) != 0) return null;
        GhidraAction found = null;
        for (GhidraAction action : values()) {
            if (action.key == 0 || action.key != key || action.modifiers != pressed) continue;
            if (action.isForCode() == inCode) return action;
            if (!action.isForCode()) found = action;
        }
        return found;
    }

    /** The key as Ghidra writes it, for example {@code Ctrl+Shift+E}, or an empty text. */
    @NonNull
    String shortcut() {
        if (key == 0) return "";
        String text = (modifiers & META_CTRL_ON) != 0 ? "Ctrl+" : "";
        if ((modifiers & META_SHIFT_ON) != 0) text += "Shift+";
        if ((modifiers & META_ALT_ON) != 0) text += "Alt+";
        return text + switch (key) {
            case KEYCODE_SEMICOLON -> ";";
            case KEYCODE_LEFT_BRACKET -> "[";
            case KEYCODE_DPAD_LEFT -> "Left";
            case KEYCODE_DPAD_RIGHT -> "Right";
            case KEYCODE_DPAD_UP -> "Up";
            case KEYCODE_DPAD_DOWN -> "Down";
            case KEYCODE_F1 -> "F1";
            default -> String.valueOf((char) ('A' + key - KEYCODE_A));
        };
    }
}
