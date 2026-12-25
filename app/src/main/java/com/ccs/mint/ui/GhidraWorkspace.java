package com.ccs.mint.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.DialogInterface;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.text.InputFilter;
import android.view.KeyEvent;
import android.view.KeyboardShortcutGroup;
import android.view.KeyboardShortcutInfo;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.appcompat.app.AlertDialog;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;
import com.ccs.mint.core.ProgramOutline;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.ArrayList;
import java.util.List;

/**
 * The look of the workspace for people who know Ghidra: several windows over one address, with the menus and the keys
 * of its CodeBrowser. {@link CodeBrowser} is what the windows show, {@link GhidraMenus} how the actions are offered,
 * and this class runs them.
 */
final class GhidraWorkspace implements WorkspaceScreen, CodeBrowser.Host, GhidraMenus.Host {
    /** How soon after the first press of Back another one leaves the program. */
    private static final long LEAVE_MS = 3_000;
    /** A window that is ready sooner than this must not make the line of the progress blink. */
    private static final long QUIET_MS = 150;

    private final WorkspaceActivity activity;
    final CodeBrowser browser;
    private final GhidraMenus menus;
    private final View progress;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable showProgress;
    @Nullable private MintSession session;
    private boolean opening, working;
    private long leaveUntil;

    GhidraWorkspace(@NonNull WorkspaceActivity activity, @NonNull WorkspaceViewModel model, @NonNull Highlighter highlighter, @Nullable Bundle state) {
        this.activity = activity;
        progress = activity.findViewById(R.id.progress);
        showProgress = () -> progress.setVisibility(View.VISIBLE);
        // The filters are at the lower edges of the windows. The screen moves up for the one in use, because windows that
        // share what the keyboard leaves would have no room for a filter. GhidraWindows does the rest.
        activity.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_PAN);
        activity.findViewById(R.id.program_info).setOnClickListener(view -> activity.showSupportDetails());
        // A large screen has the menu bar and the toolbar instead.
        final View sheet = activity.findViewById(R.id.project_actions), goTo = activity.findViewById(R.id.go_to);
        menus = new GhidraMenus(activity, this);
        if (sheet != null) sheet.setOnClickListener(view -> menus.openSheet());
        if (goTo != null) goTo.setOnClickListener(view -> promptGoTo());
        browser = new CodeBrowser(activity, model, highlighter, state, this);
    }

    // --------------------------------------------------------------- workspace

    @Override
    public void replaced() {
        activity.dismissPseudoDiagnostics();
        activity.findViewById(R.id.learn_guide).setVisibility(View.GONE);
    }

    @Override
    public void open(@NonNull MintSession opened, @NonNull String name) {
        session = opened;
        // An action on the program before this one does not report its end any more.
        activity.busy(false);
        final View tools = activity.findViewById(R.id.tool_row);
        if (tools != null) tools.setVisibility(View.VISIBLE);
        browser.open(opened, name);
    }

    @Override
    public void suspend(boolean edits) {
        if (!edits) return;
        activity.dismissPseudoDiagnostics();
        browser.invalidate();
    }

    @Override public void reload() { browser.reload(); }
    @Override public void resume() { browser.refresh(); }
    @Override public long address() { return browser.address(); }

    @Override
    public long function() {
        final ProgramFunction function = browser.function();
        return function == null ? NO_FUNCTION : function.entry();
    }

    @Override public void goTo(long address) { browser.goTo(address); }
    @Override public void goTo(long address, int pane) { browser.goTo(address, pane); }
    @Override public void show(int pane) { browser.show(pane); }

    @Override
    public void showProgram(int pane) {
        browser.setProgram(pane, true);
        browser.show(pane);
    }

    /** Following calls to their end and pressing Back once too often must not close the program without a word. */
    @Override
    public boolean back() {
        if (session == null) return false;
        if (browser.back()) return true;
        final long now = SystemClock.uptimeMillis();
        if (now < leaveUntil) return false;
        leaveUntil = now + LEAVE_MS;
        toast(activity.getString(R.string.back_again));
        return true;
    }

    @Override public void log(@Nullable String message) { browser.log(message); }

    /** One line for each thing that Mint can do, in the words of the menus. The line in the title bar opens the exact limits. */
    @Override
    public void logSupport(@NonNull String line, @NonNull String details, @Nullable SupportMatrix.Row cell) {
        if (cell == null) {
            log(activity.getString(R.string.support_unlisted));
            return;
        }
        final String[] names = activity.getResources().getStringArray(R.array.support_operations);
        int width = 0;
        for (String name : names) width = Math.max(width, name.length());
        final StringBuilder out = new StringBuilder(activity.getString(R.string.support_heading, cell.format + ", " + cell.isa + ", " + cell.order + "-endian"));
        for (int i = 0; i < names.length; ++i) {
            final SupportMatrix.Op operation = cell.operation(SupportMatrix.OPERATIONS[i]);
            if (names[i].isEmpty() || operation == null) continue;
            out.append("\n  ").append(names[i]).append(" ".repeat(width - names[i].length() + 2)).append(activity.getString(switch (operation.status) {
                case "production" -> R.string.support_yes;
                case "experimental" -> R.string.support_experimental;
                default -> R.string.support_no;
            }));
        }
        log(out.append('\n').append(activity.getString(R.string.support_limits)).toString());
    }

    @Override
    public void update(boolean opening, boolean working) {
        this.opening = opening;
        this.working = working;
        final View sheet = activity.findViewById(R.id.project_actions), goTo = activity.findViewById(R.id.go_to);
        if (sheet != null) sheet.setEnabled(!opening);
        if (goTo != null) goTo.setEnabled(isAvailable(GhidraAction.GO_TO));
        menus.update();
        main.removeCallbacks(showProgress);
        if (working) progress.setVisibility(View.VISIBLE);
        else if (!browser.isBusy()) progress.setVisibility(View.INVISIBLE);
        else if (progress.getVisibility() != View.VISIBLE) main.postDelayed(showProgress, QUIET_MS);
    }

    @Override public boolean isBusy() { return browser.isBusy(); }
    @Override public void save(@NonNull Bundle out) { browser.save(out); }

    @Override
    public void destroy() {
        main.removeCallbacks(showProgress);
        menus.dismiss();
        browser.destroy();
        session = null;
    }

    // ---------------------------------------------------------------- keyboard

    /** The keys of the menus and of the window in use. A field that the user types into keeps its own. */
    @Override
    public boolean onKey(@NonNull KeyEvent event) {
        final View focused = activity.getCurrentFocus();
        final boolean down = event.getAction() == KeyEvent.ACTION_DOWN, menuKey = event.getKeyCode() == KeyEvent.KEYCODE_MENU;
        if (!down && !menuKey || focused instanceof EditText) return false;
        // What had the keys can be gone, and nothing takes its place after a touch.
        if (focused == null) browser.windows.focus();
        if (menuKey || event.getKeyCode() == KeyEvent.KEYCODE_F10 && event.hasModifiers(KeyEvent.META_SHIFT_ON)) {
            // An open menu closes when the user lets the menu key go, so it opens no sooner than that.
            if (down != menuKey && event.getRepeatCount() == 0) browser.openMenu();
            return true;
        }
        final boolean inCode = browser.windows.active() == Pane.C && !browser.isProgram(Pane.C);
        final GhidraAction action = GhidraAction.forKey(event.getKeyCode(), event.getMetaState(), inCode);
        if (action == null || !isAvailable(action)) return browser.onKey(event);
        if (event.getRepeatCount() == 0) run(action);
        return true;
    }

    @Override public void onTouchDown(@NonNull MotionEvent event) { browser.windows.onTouchDown(event); }
    @Override public void onTouchUp() { browser.windows.onTouchUp(); }

    @Override
    public void listShortcuts(@NonNull List<KeyboardShortcutGroup> groups) {
        for (GhidraAction.Menu menu : GhidraAction.Menu.values()) {
            final List<KeyboardShortcutInfo> keys = new ArrayList<>();
            for (GhidraAction action : menu.withKeys()) keys.add(new KeyboardShortcutInfo(describe(action), action.key, action.modifiers));
            if (menu == GhidraAction.Menu.NAVIGATION) {
                keys.add(new KeyboardShortcutInfo(activity.getString(R.string.keys_select), KeyEvent.KEYCODE_DPAD_DOWN, 0));
                keys.add(new KeyboardShortcutInfo(activity.getString(R.string.keys_follow), KeyEvent.KEYCODE_ENTER, 0));
                keys.add(new KeyboardShortcutInfo(activity.getString(R.string.keys_menu), KeyEvent.KEYCODE_F10, KeyEvent.META_SHIFT_ON));
                keys.add(new KeyboardShortcutInfo(activity.getString(R.string.keys_window), KeyEvent.KEYCODE_TAB, 0));
            }
            if (!keys.isEmpty()) groups.add(new KeyboardShortcutGroup(activity.getString(menu.label), keys));
        }
    }

    /** The name of an action, with the window that its key works in when that is only one. */
    private String describe(GhidraAction action) {
        final String name = activity.getString(action.label);
        return action.isForCode() ? name + " (" + activity.getString(R.string.window_decompile) + ")" : name;
    }

    private void showShortcuts() {
        final LinearLayout rows = new LinearLayout(activity);
        rows.setOrientation(LinearLayout.VERTICAL);
        final int margin = Math.round(24 * activity.getResources().getDisplayMetrics().density);
        rows.setPadding(margin, margin / 3, margin, margin / 3);
        for (GhidraAction.Menu menu : GhidraAction.Menu.values()) {
            if (menu.withKeys().isEmpty()) continue;
            final TextView heading = new TextView(activity);
            heading.setText(menu.label);
            heading.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleSmall);
            heading.setPadding(0, margin / 2, 0, margin / 8);
            rows.addView(heading);
            for (GhidraAction action : menu.withKeys()) addShortcut(rows, describe(action), action.shortcut());
            if (menu == GhidraAction.Menu.NAVIGATION) {
                addShortcut(rows, activity.getString(R.string.keys_select), "↑ ↓ ← →");
                addShortcut(rows, activity.getString(R.string.keys_follow), "Enter");
                addShortcut(rows, activity.getString(R.string.keys_menu), "Shift+F10");
                addShortcut(rows, activity.getString(R.string.keys_window), "Tab");
            }
        }
        final ScrollView scroll = new ScrollView(activity);
        scroll.addView(rows);
        new MaterialAlertDialogBuilder(activity).setTitle(R.string.menu_help_shortcuts).setView(scroll)
                .setPositiveButton(R.string.ws_close, null).show();
    }

    private void addShortcut(LinearLayout rows, String name, String key) {
        final int space = Math.round(3 * activity.getResources().getDisplayMetrics().density);
        final LinearLayout row = new LinearLayout(activity);
        final TextView left = new TextView(activity), right = new TextView(activity);
        left.setText(name);
        right.setText(key);
        right.setTypeface(Typeface.MONOSPACE);
        right.setPaddingRelative(4 * space, 0, 0, 0);
        row.setPadding(0, space, 0, space);
        row.addView(left, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        row.addView(right);
        rows.addView(row);
    }

    // ----------------------------------------------------------------- actions

    @Override
    public boolean isAvailable(@NonNull GhidraAction action) {
        // An action on an address has to wait until the program has been read and there is one.
        final boolean ready = session != null && !opening && browser.isPlaced();
        return switch (action) {
            case HELP_WINDOW, HELP_CONTENTS, HELP_GHIDRA, HELP_SHORTCUTS, FEEDBACK, ABOUT -> true;
            case SUPPORT -> activity.supportDetails != null;
            case IMPORT_FILE, RESTORE_PROJECT -> !opening;
            case CLOSE_PROGRAM, LOOK -> !working;
            case PREVIOUS_LOCATION -> ready && browser.canGoBack();
            case NEXT_LOCATION -> ready && browser.canGoForward();
            case RESET_LAYOUT -> ready && browser.windows.isDocked();
            // They work on the word that is chosen in the code of one function.
            case RENAME_VARIABLE, RETYPE_VARIABLE -> ready && browser.windows.active() == Pane.C && !browser.isProgram(Pane.C);
            default -> ready;
        };
    }

    @Override public void run(@NonNull GhidraAction action) { run(action, browser.address()); }

    /** Runs an action of the menus on an address. */
    private void run(@NonNull GhidraAction action, long address) {
        final MintSession active = session;
        if (action.pane >= 0) {
            browser.show(action.pane);
            return;
        }
        switch (action) {
            case IMPORT_FILE -> activity.pickFile();
            case LOAD_DEBUG -> activity.pickDocument(WorkspaceActivity.DEBUG_IMPORT_REQUEST);
            case SAVE_PROJECT -> activity.saveProject(true);
            case SHARE_PROJECT -> activity.shareProject();
            case EXPORT_PROGRAM -> createDocument("application/octet-stream", "mint-patched.bin", WorkspaceActivity.EXPORT_REQUEST);
            case EXPORT_C -> activity.preparePseudoCExport();
            case ARCHIVE_PROJECT -> createDocument("application/zip", "mint-project.mintproj", WorkspaceActivity.PROJECT_SAVE_REQUEST);
            case RESTORE_PROJECT -> activity.pickDocument(WorkspaceActivity.PROJECT_OPEN_REQUEST);
            case CLOSE_PROGRAM -> activity.returnToWelcome(false);
            case UNDO, REDO -> undo(active, action == GhidraAction.REDO);
            case EDIT_LABEL -> {
                final ProgramFunction named = browser.index().entryAt(address);
                final String label = named != null ? named.label() : browser.index().labelAt(address);
                editAddress(address, named == null ? action.label : R.string.code_rename_function, "name", 0, label == null ? "" : label);
            }
            case SET_COMMENT -> editAddress(address, action.label, "comment", 0, "");
            case BOOKMARK -> editAddress(address, action.label, "bookmark", 0, "");
            case CREATE_FUNCTION -> createFunction(address);
            case EDIT_SIGNATURE -> {
                // The signature belongs to the function, wherever in it the cursor is.
                final ProgramFunction function = browser.index().functionAt(address);
                final CodeWindow code = function != null && function.equals(browser.function()) ? browser.functionCode() : null;
                editAddress(function == null ? address : function.entry(), action.label, "prototype", R.string.address_prototype_help,
                        code == null ? "" : ShownCode.prototype(code.text.getText().toString()));
            }
            case DATA_TYPE -> editAddress(address, action.label, "data", R.string.address_data_help, "");
            case PATCH_INSTRUCTION -> activity.promptAssembly(address);
            case PATCH_BYTES -> editAddress(address, action.label, "patch", R.string.address_patch_help, "");
            case RENAME_VARIABLE, RETYPE_VARIABLE -> editVariable(action == GhidraAction.RENAME_VARIABLE);
            case LOCAL_VARIABLES -> activity.showLocalVariables();
            case CREATE_STRUCTURE -> activity.showSuggestedLayouts();
            case LOOK -> activity.chooseLook();
            case AUTO_ANALYZE -> activity.mutateProject(active::reanalyze);
            case ANALYZE_AGAIN -> activity.confirmDiscardDerivedCache();
            case RTTI -> activity.showReport(activity.getString(R.string.ws_cxx), MintSession::cxxMetadata);
            case DWARF -> activity.showReport(activity.getString(R.string.ws_dwarf_debug), MintSession::debugInfo);
            case PROTOTYPES -> activity.showReport(activity.getString(R.string.ws_call_prototypes), MintSession::interproceduralPrototypes);
            case ABI_STORAGE -> {
                final long function = browser.functionOrAddress();
                activity.showReport(activity.getString(R.string.ws_abi_storage), s -> s.abi(function));
            }
            case PROVENANCE -> activity.showReport(activity.getString(R.string.ws_provenance), s -> s.provenance(address));
            case GRAPH_FLOW, GRAPH_CALLS -> {
                browser.setProgram(Pane.GRAPH, action == GhidraAction.GRAPH_CALLS);
                browser.show(Pane.GRAPH);
            }
            case GO_TO -> promptGoTo();
            case PREVIOUS_LOCATION -> browser.back();
            case NEXT_LOCATION -> browser.forward();
            case PREVIOUS_FUNCTION -> browser.nextFunction(true);
            case NEXT_FUNCTION -> browser.nextFunction(false);
            case PROGRAM_START -> browser.goTo(browser.index().start());
            case SOURCE_LINE -> activity.showSource(address);
            case SEARCH_TEXT -> promptSearch(false);
            case SEARCH_MEMORY -> promptSearch(true);
            case SEARCH_STRINGS -> showProgram(Pane.STRINGS);
            case REFERENCES -> activity.showReferences(address);
            case VERSION_TRACKING -> activity.showVersionTracking();
            case DEBUGGER -> activity.showDebugger();
            case PLUGINS -> activity.showNativePlugins();
            case SCRIPT_MANAGER -> showScripts();
            case RESET_LAYOUT -> browser.windows.reset();
            case HELP_WINDOW -> WorkspaceHelp.showWindow(activity, browser.windows.active());
            case HELP_CONTENTS -> WorkspaceHelp.show(activity);
            case HELP_GHIDRA -> WorkspaceHelp.showGhidra(activity);
            case HELP_SHORTCUTS -> showShortcuts();
            case SUPPORT -> activity.showSupportDetails();
            case FEEDBACK -> activity.composeFeedback(activity.versionName());
            case ABOUT -> activity.showLicences();
            default -> throw new IllegalStateException("no handler for " + action);
        }
    }

    /**
     * Undo history is session-only. An empty stack here is a real "nothing to reverse" — after a reopen or an import —
     * not a failed replay, so the message says so instead of showing a status code.
     */
    private void undo(MintSession active, boolean redo) {
        activity.mutateProject(() -> {
            if ((redo ? active.redoDepth() : active.undoDepth()) == 0)
                throw new IllegalStateException(activity.getString(redo ? R.string.ws_nothing_to_redo : R.string.ws_nothing_to_undo));
            active.undoEdit(redo);
        });
    }

    private void createDocument(String type, String name, int request) {
        activity.startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType(type).addCategory(Intent.CATEGORY_OPENABLE)
                .putExtra(Intent.EXTRA_TITLE, name), request);
    }

    // ----------------------------------------------------------- context menus

    @Override public void onBusy() { update(opening, working); }
    @Override public void onPlace() { menus.update(); }
    @Override public void onIndexed() { activity.offerLesson(); }
    @Override public void problem(@NonNull String message) { activity.showProjectError(message); }
    @Override public void typeChosen(@NonNull ProgramOutline.Type type) { promptType(type.declaration()); }

    @Override
    public void showDiagnostics(@NonNull MintSession.DecompileView result, long entry) {
        final long shift = browser.index().shift(entry);
        activity.showPseudoDiagnostics(result, shift, () -> browser.isDecompiled(result, entry),
                item -> browser.showInstructions(entry, item.address + shift, item.instructionEnd + shift));
    }

    @Override
    public void addressMenu(long address, long target, float x, float y) {
        final List<List<GhidraMenus.Item>> groups = new ArrayList<>();
        if (target != ListingRow.NO_TARGET) groups.add(List.of(item(activity.getString(R.string.code_go_to, nameOf(target)), () -> browser.follow(target))));
        groups.add(showItems(address, browser.windows.active()));
        groups.addAll(menus.items(GhidraAction.ADDRESS, action -> run(action, address)));
        menus.open(x, y, groups);
    }

    private static GhidraMenus.Item item(String label, Runnable run) { return new GhidraMenus.Item(label, run); }
    private GhidraMenus.Item item(@StringRes int label, Runnable run) { return item(activity.getString(label), run); }

    /** The lines that show an address in another window than {@code from}. */
    private List<GhidraMenus.Item> showItems(long address, int from) {
        final List<GhidraMenus.Item> items = new ArrayList<>();
        if (from != Pane.DISASM) items.add(item(R.string.show_in_listing, () -> browser.showIn(address, Pane.DISASM)));
        if (from != Pane.C) items.add(item(R.string.show_in_decompile, () -> browser.showIn(address, Pane.C)));
        if (from != Pane.IR) items.add(item(R.string.show_in_ir, () -> browser.showIn(address, Pane.IR)));
        // The window of the graph leads from the call graph to that of the function as well.
        if (from != Pane.GRAPH || browser.isProgram(from)) items.add(item(R.string.show_in_graph, () -> browser.showIn(address, Pane.GRAPH)));
        items.add(item(R.string.menu_source_line, () -> activity.showSource(address)));
        return items;
    }

    private String nameOf(long address) {
        final ProgramFunction function = browser.index().entryAt(address);
        final String label = function != null ? function.label() : browser.index().labelAt(address);
        return label == null ? TreeNode.hex(address) : label;
    }

    /** What the Decompile and the IR window offer for the touched word and line, or without them for the whole text. */
    @Override
    public void codeMenu(int pane, @NonNull CodeWindow code, int offset, float x, float y) {
        final List<List<GhidraMenus.Item>> groups = new ArrayList<>();
        final ProgramFunction function = browser.function();
        if (offset >= 0) {
            final long target = CodeBrowser.targetAt(code, offset), address = browser.address();
            final String word = code.word(offset);
            if (target != ListingRow.NO_TARGET) groups.add(List.of(item(activity.getString(R.string.code_go_to, word), () -> browser.follow(target))));
            if (!browser.isProgram(pane) && function != null) {
                // The function that the word names, or else the one on the screen.
                final boolean named = target != ListingRow.NO_TARGET && browser.index().entryAt(target) != null;
                final long entry = named ? target : function.entry();
                if (pane == Pane.C) {
                    if (!named && code.isNameAt(offset)) groups.addAll(menus.items(new GhidraAction[][]{{GhidraAction.RENAME_VARIABLE, GhidraAction.RETYPE_VARIABLE}}, this::run));
                    groups.add(List.of(item(R.string.code_rename_function, () -> run(GhidraAction.EDIT_LABEL, entry)),
                            item(GhidraAction.EDIT_SIGNATURE.label, () -> run(GhidraAction.EDIT_SIGNATURE, entry)),
                            item(GhidraAction.LOCAL_VARIABLES.label, () -> run(GhidraAction.LOCAL_VARIABLES)),
                            item(GhidraAction.CREATE_STRUCTURE.label, () -> run(GhidraAction.CREATE_STRUCTURE))));
                }
                groups.addAll(menus.items(new GhidraAction[][]{{GhidraAction.SET_COMMENT, GhidraAction.BOOKMARK, GhidraAction.REFERENCES}}, action -> run(action, address)));
                groups.add(showItems(address, pane));
            }
            groups.add(List.of(item(R.string.code_copy_line, () -> copy(code.line(code.lineAt(offset))))));
        }
        final List<GhidraMenus.Item> all = new ArrayList<>();
        all.add(item(R.string.code_copy_all, () -> copy(code.text.getText().toString())));
        all.add(new GhidraMenus.Item(activity.getString(R.string.code_select), null, true, code.isSelectable(), () -> browser.setSelectable(pane, !code.isSelectable())));
        if (pane == Pane.C) all.addAll(menus.items(new GhidraAction[][]{{GhidraAction.EXPORT_C}}, this::run).get(0));
        groups.add(all);
        menus.open(x, y, groups);
    }

    private void copy(@NonNull String text) {
        try {
            activity.getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText(activity.getString(R.string.app_name), text));
        } catch (RuntimeException tooLong) {
            problem(activity.getString(R.string.code_copy_failed));
            return;
        }
        // Newer versions of Android show the copied text themselves.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) toast(activity.getString(R.string.code_copied));
    }

    // ----------------------------------------------------------------- dialogs

    /** Asks for one line. Enter confirms it, as in Ghidra. */
    private void prompt(@NonNull CharSequence title, @Nullable CharSequence message, @NonNull EditText input, @StringRes int button, @NonNull Runnable confirm) {
        // Without a filter of its own, a field of one line cuts a longer text on newer versions of Android.
        input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(Integer.MAX_VALUE)});
        input.setSingleLine();
        // In line with the title.
        final FrameLayout frame = new FrameLayout(activity);
        final int margin = Math.round(20 * activity.getResources().getDisplayMetrics().density);
        frame.setPadding(margin, 0, margin, 0);
        frame.addView(input);
        final AlertDialog dialog = new MaterialAlertDialogBuilder(activity).setTitle(title).setMessage(message).setView(frame)
                .setPositiveButton(button, (d, w) -> confirm.run()).setNegativeButton(android.R.string.cancel, null).show();
        // The Enter key reports itself once more when it comes up.
        input.setOnEditorActionListener((view, action, key) -> key != null && key.getAction() == KeyEvent.ACTION_UP
                || dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick());
        input.requestFocus();
        input.selectAll();
    }

    private void promptGoTo() {
        final EditText input = new EditText(activity);
        input.setHint(R.string.go_to_hint);
        prompt(activity.getString(R.string.menu_go_to), null, input, R.string.ws_go, () -> {
            final String text = input.getText().toString().trim();
            final Long named = browser.index().find(text);
            try { browser.goTo(named != null ? named : WorkspaceActivity.parseHexAddress(text)); }
            catch (NumberFormatException e) { problem(activity.getString(R.string.go_to_error)); }
        });
    }

    /** Searches the names, comments and strings, or with {@code bytes} the memory. */
    private void promptSearch(boolean bytes) {
        final EditText input = new EditText(activity);
        input.setHint(bytes ? R.string.search_memory_hint : R.string.search_text_hint);
        prompt(activity.getString(bytes ? R.string.search_memory_title : R.string.search_text_title), null, input, R.string.ws_search_button, () -> {
            final String query = (bytes ? "bytes: " : "") + input.getText();
            activity.showAddressResults(activity.getString(R.string.ws_search_button), active -> active.search(query));
        });
    }

    private void showScripts() {
        new MaterialAlertDialogBuilder(activity).setTitle(R.string.menu_script_manager)
                .setItems(new String[]{activity.getString(R.string.ws_lua_editor), activity.getString(R.string.ws_open_lua)}, (dialog, which) -> {
                    if (which == 0) activity.promptScript(WorkspaceActivity.SCRIPT_EXAMPLE);
                    else activity.pickDocument(WorkspaceActivity.SCRIPT_REQUEST);
                }).setNegativeButton(R.string.ws_close, null).show();
    }

    /** Creates a function at once, as in Ghidra. An entry that the user created before can be removed the same way. */
    private void createFunction(long address) {
        final MintSession active = session;
        if (active == null) return;
        activity.readAnnotation(active, address, "function", own -> {
            if (own != null && !own.isEmpty()) new MaterialAlertDialogBuilder(activity).setTitle(R.string.address_function_remove)
                    .setMessage(activity.getString(R.string.address_function_created, TreeNode.hex(address)))
                    .setPositiveButton(R.string.address_remove, (d, w) -> activity.saveAnnotation(active, address, "function", ""))
                    .setNegativeButton(android.R.string.cancel, null).show();
            else if (browser.index().entryAt(address) != null) toast(activity.getString(R.string.address_function_exists));
            else activity.saveAnnotation(active, address, "function", "code");
        });
    }

    /**
     * Asks for a note of one kind at an address. {@code help} explains what can be written, or is 0. {@code present} is
     * what the program has there without a note of the user, so that the user changes it instead of typing it again.
     */
    private void editAddress(long address, @StringRes int title, @NonNull String kind, @StringRes int help, @NonNull String present) {
        final MintSession active = session;
        if (active == null) return;
        activity.readAnnotation(active, address, kind, own -> {
            final String saved = own == null ? "" : own, shown = saved.isEmpty() ? present : saved;
            final EditText input = new EditText(activity);
            input.setText(shown);
            input.setHint(R.string.address_empty_override);
            if ("patch".equals(kind)) input.setTypeface(Typeface.MONOSPACE);
            prompt(activity.getString(R.string.address_dialog_title, activity.getString(title).replace("…", ""), TreeNode.hex(address)),
                    help == 0 ? null : activity.getString(help), input, R.string.address_save, () -> {
                        final String edited = input.getText().toString();
                        if (!edited.equals(shown) && !edited.equals(saved)) activity.saveAnnotation(active, address, kind, edited);
                    });
            // A comment can have several lines, so Enter belongs to its text.
            if ("comment".equals(kind)) {
                input.setSingleLine(false);
                input.setOnEditorActionListener(null);
            }
        });
    }

    /** Renames or retypes what the user has chosen in the Decompile window: a variable, a parameter, a function or a label. */
    private void editVariable(boolean rename) {
        final MintSession active = session;
        final CodeWindow code = browser.functionCode();
        final ProgramFunction function = browser.function();
        if (active == null || function == null || code == null || code.caret() < 0 || !code.isNameAt(code.caret())) {
            toast(activity.getString(R.string.variable_pick));
            return;
        }
        final long entry = function.entry();
        final String word = code.chosenWord(), shown = code.text.getText().toString();
        activity.readVariables(active, entry, variables -> {
            final LocalVariable variable = LocalVariable.named(variables, word);
            final Long address = browser.index().find(word);
            if (variable != null) promptVariable(active, entry, variable, shown, rename);
            // The engine keeps the names and types of parameters in the signature.
            else if (ShownCode.isParameter(shown, word)) run(GhidraAction.EDIT_SIGNATURE, entry);
            else if (address != null) run(rename ? GhidraAction.EDIT_LABEL : browser.index().entryAt(address) != null ? GhidraAction.EDIT_SIGNATURE : GhidraAction.DATA_TYPE, address);
            else toast(activity.getString(R.string.variable_none, word));
        });
    }

    private void promptVariable(MintSession active, long entry, LocalVariable variable, String code, boolean rename) {
        final String saved = rename ? variable.savedName() : variable.type();
        final String present = rename ? variable.name() : saved.isEmpty() ? ShownCode.typeOf(code, variable.name()) : saved;
        final EditText input = new EditText(activity);
        input.setText(present);
        prompt(activity.getString(rename ? R.string.variable_rename_title : R.string.variable_retype_title, variable.name()),
                rename ? activity.getString(R.string.variable_name_help) : activity.getString(R.string.variable_type_help, variable.bytes()),
                input, R.string.address_save, () -> {
                    final String edited = input.getText().toString().trim();
                    if (edited.equals(present) || edited.equals(saved)) return;
                    activity.mutateProject(() -> active.editLocal(entry, variable.identity(), rename ? edited : variable.savedName(), rename ? variable.type() : edited));
                });
    }

    @Override
    public void typesMenu(@NonNull View button) {
        menus.open(button, List.of(
                List.of(item(R.string.advanced_types_add, () -> promptType("")), item(R.string.advanced_types_remove, this::promptTypeRemoval)),
                List.of(item(R.string.advanced_types_import, () -> activity.pickDocument(WorkspaceActivity.LIBRARY_REQUEST))),
                List.of(item(R.string.advanced_types_view, () -> activity.showReport(activity.getString(R.string.advanced_types_report), MintSession::types)),
                        item(R.string.advanced_types_header, () -> activity.showReport(activity.getString(R.string.advanced_types_header_report), MintSession::typesCHeader)),
                        item(R.string.advanced_types_signatures, () -> activity.showReport(activity.getString(R.string.advanced_types_signature_report), MintSession::signatureLibrary)))));
    }

    /** Defines a type, or changes one when its declaration is given. */
    private void promptType(@NonNull String declaration) {
        final MintSession active = session;
        if (active == null) return;
        final EditText input = new EditText(activity);
        input.setHint("Packet=struct{length:u32;bytes:u8[16];next:Packet*}");
        input.setText(declaration);
        prompt(activity.getString(R.string.advanced_types_define), null, input, R.string.advanced_save, () -> {
            final String edited = input.getText().toString();
            activity.mutateProject(() -> active.defineType(edited));
        });
    }

    private void promptTypeRemoval() {
        final MintSession active = session;
        if (active == null) return;
        final EditText input = new EditText(activity);
        input.setHint(R.string.advanced_types_name);
        prompt(activity.getString(R.string.advanced_types_remove_title), null, input, R.string.advanced_save, () -> {
            final String name = input.getText().toString();
            activity.mutateProject(() -> active.eraseType(name));
        });
    }

    private void toast(String text) { Toast.makeText(activity, text, Toast.LENGTH_SHORT).show(); }
}
