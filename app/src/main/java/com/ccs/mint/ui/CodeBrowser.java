package com.ccs.mint.ui;

import android.app.Activity;
import android.graphics.Rect;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextPaint;
import android.text.TextUtils;
import android.text.style.ClickableSpan;
import android.view.KeyEvent;
import android.view.View;
import android.widget.ImageButton;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.view.OneShotPreDrawListener;

import com.ccs.mint.R;
import com.ccs.mint.core.EntryReferences;
import com.ccs.mint.core.MintSession;
import com.ccs.mint.core.ProgramOutline;
import com.ccs.mint.core.SourceMap;
import com.ccs.mint.ui.components.GraphView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.LongStream;

/**
 * The contents of the windows over one program. They share one address, as in Ghidra: a choice in one of them moves
 * the others, and a window that is behind another one catches up when it comes to the front.
 *
 * <p>Everything shown comes from {@link MintSession}. There is deliberately no sample data: a window that renders a
 * plausible function the engine never produced is worse than an empty one, because nothing distinguishes the two.
 */
final class CodeBrowser {
    interface Host {
        /** A window began or finished to load. */
        void onBusy();
        /** The address or the window in use changed. */
        void onPlace();
        /** The functions and symbols are read, after an opening or an edit. */
        void onIndexed();
        void problem(@NonNull String message);
        /** {@code target} is where the row leads, or -1. */
        void addressMenu(long address, long target, float x, float y);
        /** {@code offset} is the touched character, or -1 for the menu of the whole window. */
        void codeMenu(int pane, @NonNull CodeWindow code, int offset, float x, float y);
        void typeChosen(@NonNull ProgramOutline.Type type);
        void typesMenu(@NonNull View button);
        void showDiagnostics(@NonNull MintSession.DecompileView result, long entry);
    }

    /** What a window shows: the whole program or one function. */
    private record Subject(boolean program, long entry) {}

    /** The text of a code window. {@code addresses} has the instruction of every IR line. */
    private record Code(CharSequence text, @Nullable MintSession.DecompileView view, @Nullable SourceMap map,
                        @Nullable SourceMap.Row[] rows, @Nullable long[] addresses) {}

    private record Block(int id, long start, long end) {}
    private record Graph(List<GraphView.Node> nodes, List<Block> blocks, int dropped) {}
    private record Index(ProgramIndex index, List<TreeNode> symbols, int instructionBytes, @Nullable String failure) {}

    private static final long NO_FUNCTION = -1;
    private static final int PAGE = 512, MOST_OPEN = 12, CHIP_WIDTH_DP = 200;
    /**
     * Largest call graph that gets drawn. Beyond this the functions with most connections are kept and the rest
     * dropped, with a line in the Console saying so: a silently truncated graph reads as a complete one.
     */
    private static final int CALL_GRAPH_LIMIT = 6_000;
    /** The blocks of a function with more instructions than this are shown without them. */
    private static final int GRAPH_CODE_LIMIT = 8_000;
    /** A longer row of a block is cut, or one symbol would decide the width of the whole graph. */
    private static final int GRAPH_COLUMNS = 48;
    /** The Listing first: its rows are read long before a function is decompiled. */
    private static final int[] ORDER = {Pane.DISASM, Pane.C, Pane.FUNCTIONS, Pane.SECTIONS, Pane.TYPES, Pane.BOOKMARKS,
            Pane.GRAPH, Pane.IR, Pane.WRITES, Pane.XREFS, Pane.STRINGS};
    /** The windows that show either the whole program or the current function. */
    private static final int[] SWITCHED = {Pane.C, Pane.IR, Pane.WRITES, Pane.GRAPH, Pane.STRINGS};
    private static final Pattern WORD = Pattern.compile("\\b[A-Za-z_][A-Za-z0-9_]*\\b"), CONSTANT = Pattern.compile("\\b0x[0-9a-fA-F]+\\b");
    private static final String STATE_PROGRAM = "browser_program", STATE_FOLDERS = "browser_folders", STATE_FILTER = "browser_filter", STATE_OPEN = "browser_open";

    private final Activity activity;
    private final WorkspaceViewModel model;
    private final Highlighter highlighter;
    private final Host host;
    private final LocationHistory history;
    private final Handler main = new Handler(Looper.getMainLooper());
    final GhidraWindows windows;

    private final ListingWindow listing;
    private final CodeWindow decompile, ir, writes, console;
    private final TreeWindow symbols, sections, types, bookmarks, strings, calls;
    private final GraphView graph;
    private final MaterialButton diagnostics;
    private final ImageButton[] switches = new ImageButton[GhidraWindows.COUNT];

    private final Subject[] shown = new Subject[GhidraWindows.COUNT];
    private final boolean[] loading = new boolean[GhidraWindows.COUNT];
    private final boolean[] program = new boolean[GhidraWindows.COUNT];
    private final LogRing log = new LogRing();
    /** The functions that the user went to, the latest last. Their entries, because an edit makes new rows. */
    private final List<Long> open = new ArrayList<>();
    /** The same functions from before a rotation, until the program is read again. */
    @Nullable private long[] reopened;

    @Nullable private MintSession session;
    private String name = "";
    private ProgramIndex index = ProgramIndex.EMPTY;
    private List<TreeNode> symbolNodes = List.of();
    private boolean indexing, placed, closed;
    private int indexings;

    private long address;
    @Nullable private ProgramFunction function;
    /** The instructions of the chosen statement. */
    private long rangeStart, rangeEnd;
    /** The code window that a phone opens for an address. */
    private int codePane = Pane.DISASM;
    /** The window that was asked to show an address, and has to say what it found. Otherwise -1. */
    private int revealing = -1;
    @Nullable private Code decompiled, lifted;
    private long decompiledEntry = NO_FUNCTION, liftedEntry = NO_FUNCTION;
    private List<Block> blocks = List.of();
    /** Every address of the graph in order, for the arrow keys. */
    private long[] graphAddresses = {};

    CodeBrowser(@NonNull Activity activity, @NonNull WorkspaceViewModel model, @NonNull Highlighter highlighter, @Nullable Bundle state, @NonNull Host host) {
        this.activity = activity;
        this.model = model;
        this.highlighter = highlighter;
        this.host = host;
        history = model.locationHistory();
        program[Pane.STRINGS] = true;
        windows = new GhidraWindows(activity, state, new GhidraWindows.Listener() {
            @Override public void onFront(int pane, boolean again) {
                if (again) shown[pane] = null;
                refresh(pane);
            }

            @Override public void onChanged() {
                rememberWindow();
                host.onPlace();
            }
        });

        listing = new ListingWindow(windows.window(Pane.DISASM), highlighter, new ListingWindow.Host() {
            @Override public void read(@NonNull Function<MintSession, ListingWindow.Page> work, @NonNull Consumer<ListingWindow.Page> show) { readListing(work, show); }
            @Override public void onLoaded() { updateStatus(); }
            @Override public void onRow(@NonNull ListingRow row) { move(row.address(), index.functionAt(row.address()), 0, 0, Pane.DISASM); }
            @Override public void onFollow(@NonNull ListingRow row) { if (row.target() != ListingRow.NO_TARGET) follow(row.target()); }
            @Override public void onMenu(@NonNull ListingRow row, float x, float y) { host.addressMenu(row.address(), row.target(), x, y); }
        });
        listing.window.addAction(R.drawable.ic_bytes, R.string.window_bytes, view -> listing.setBytesShown(!listing.areBytesShown()));

        decompile = new CodeWindow(windows.window(Pane.C), R.id.text);
        ir = new CodeWindow(windows.window(Pane.IR), R.id.ir_text);
        writes = new CodeWindow(windows.window(Pane.WRITES), R.id.writes_text);
        console = new CodeWindow(windows.window(Pane.LOG), R.id.console_text);
        diagnostics = decompile.window.findViewById(R.id.pseudo_diagnostics);
        setSelectable(Pane.C, false);
        setSelectable(Pane.IR, false);
        writes.setListener(null);
        console.setListener(null);
        for (int pane : new int[]{Pane.C, Pane.IR}) {
            final CodeWindow code = pane == Pane.C ? decompile : ir;
            final int number = pane;
            code.window.addAction(R.drawable.ic_more, R.string.window_more, button -> {
                final int[] corner = new int[2];
                button.getLocationOnScreen(corner);
                host.codeMenu(number, code, -1, corner[0], corner[1] + button.getHeight());
            });
        }

        symbols = tree(Pane.FUNCTIONS, true);
        sections = tree(Pane.SECTIONS, false);
        bookmarks = tree(Pane.BOOKMARKS, false);
        strings = tree(Pane.STRINGS, true);
        calls = tree(Pane.XREFS, false);
        types = new TreeWindow(windows.window(Pane.TYPES), true, node -> {
            ProgramOutline.Type type = ReportTree.typeOf(node, index.outline);
            if (type != null) host.typeChosen(type);
        });
        types.window.addAction(R.drawable.ic_more, R.string.window_types, host::typesMenu);
        symbols.open(SymbolTree.FUNCTIONS);
        sections.open("program");
        types.open("program");

        graph = windows.window(Pane.GRAPH).findViewById(R.id.graph);
        graph.setDetailed(new GraphView.OnDetailListener() {
            @Override public void onClick(@NonNull GraphView.Node node, long at) {
                if (at == -1) return;
                if (program[Pane.GRAPH]) goTo(at, Pane.GRAPH);
                else {
                    graph.mark(node.id, at);
                    move(at, function, 0, 0, Pane.GRAPH);
                }
            }

            @Override public void onMenu(@NonNull GraphView.Node node, long at, float x, float y) {
                if (at == -1) return;
                if (!program[Pane.GRAPH]) onClick(node, at);
                host.addressMenu(at, ListingRow.NO_TARGET, x, y);
            }
        });

        for (int pane : SWITCHED) {
            final int number = pane;
            switches[pane] = windows.window(pane).addAction(pane == Pane.GRAPH ? R.drawable.ic_graph : R.drawable.ic_whole_program,
                    pane == Pane.GRAPH ? R.string.window_call_graph : R.string.window_whole_program, view -> setProgram(number, !program[number]));
        }
        restore(state);
        for (int pane : SWITCHED) windows.window(pane).setChecked(switches[pane], program[pane]);
        console.show(activity.getString(R.string.ws_log_empty));
    }

    private TreeWindow tree(int pane, boolean filtered) {
        return new TreeWindow(windows.window(pane), filtered, new TreeWindow.Listener() {
            @Override public void onOpen(@NonNull TreeNode node) {
                if (node.address != TreeNode.NO_ADDRESS) goTo(node.address);
            }

            @Override public void onLoad(@NonNull TreeNode node) { loadCalls(node); }

            @Override public void onMenu(@NonNull TreeNode node, float x, float y) {
                if (node.address != TreeNode.NO_ADDRESS) host.addressMenu(node.address, ListingRow.NO_TARGET, x, y);
            }
        });
    }

    // ------------------------------------------------------------------- state

    void save(@NonNull Bundle out) {
        windows.save(out);
        out.putBooleanArray(STATE_PROGRAM, program);
        out.putStringArrayList(STATE_FOLDERS, symbols.openFolders());
        out.putString(STATE_FILTER, symbols.filter());
        out.putLongArray(STATE_OPEN, placed ? open.stream().mapToLong(Long::longValue).toArray() : reopened);
    }

    private void restore(@Nullable Bundle state) {
        if (state == null) return;
        reopened = state.getLongArray(STATE_OPEN);
        boolean[] whole = state.getBooleanArray(STATE_PROGRAM);
        if (whole != null) System.arraycopy(whole, 0, program, 0, Math.min(whole.length, program.length));
        ArrayList<String> folders = state.getStringArrayList(STATE_FOLDERS);
        if (folders != null) symbols.setOpenFolders(folders);
        String filter = state.getString(STATE_FILTER);
        if (filter != null) symbols.setFilter(filter);
    }

    long address() { return address; }
    @Nullable ProgramFunction function() { return function; }
    /** The entry of the current function, or the address itself outside of one. */
    long functionOrAddress() { return function == null ? address : function.entry(); }
    @NonNull ProgramIndex index() { return index; }
    /** True for a window that shows the whole program instead of the current function. */
    boolean isProgram(int pane) { return program[pane]; }
    boolean canGoBack() { return history.canGoBack(); }
    boolean canGoForward() { return history.canGoForward(); }

    boolean isBusy() {
        if (indexing) return true;
        for (boolean each : loading) if (each) return true;
        return false;
    }

    private void rememberWindow() {
        int active = windows.active();
        if (active == Pane.DISASM || active == Pane.C) codePane = active;
        if (!placed) return;
        model.rememberPane(active);
        history.move(place(active));
    }

    private LocationHistory.Place place(int pane) { return new LocationHistory.Place(address, function == null ? NO_FUNCTION : function.entry(), pane); }

    // ----------------------------------------------------------------- program

    /** Shows a program in place of the present one. */
    void open(@NonNull MintSession next, @NonNull String program) {
        close();
        session = next;
        name = program;
        int pane = GhidraWindows.valid(model.pane()) ? model.pane() : Pane.FUNCTIONS;
        // The Symbol Tree is on the screen anyway when there is room for several windows.
        windows.select(windows.isDocked() && pane == Pane.FUNCTIONS ? Pane.DISASM : pane);
        reload();
    }

    private void close() {
        session = null;
        placed = false;
        indexing = false;
        ++indexings;
        invalidate();
        index = ProgramIndex.EMPTY;
        symbolNodes = List.of();
        function = null;
        address = 0;
        open.clear();
        listing.clear();
        for (CodeWindow code : new CodeWindow[]{decompile, ir, writes}) code.show("");
        for (TreeWindow tree : new TreeWindow[]{symbols, sections, types, bookmarks, strings, calls}) tree.show(List.of());
        graph.setNodes(new ArrayList<>());
        updateChips();
    }

    void destroy() { closed = true; }

    /** Drops what is being loaded, because the program is about to change. {@link #refresh()} loads it again. */
    void invalidate() {
        Arrays.fill(shown, null);
        Arrays.fill(loading, false);
        diagnostics.setVisibility(View.GONE);
        host.onBusy();
    }

    /** Reads the functions and symbols again, and then every window on the screen. */
    void reload() {
        invalidate();
        final MintSession active = session;
        if (active == null) return;
        final int asked = ++indexings;
        indexing = true;
        host.onBusy();
        model.worker().execute(() -> {
            final Index next = readIndex(active);
            main.post(() -> {
                if (closed || active != session || asked != indexings) return;
                indexing = false;
                index = next.index;
                symbolNodes = next.symbols;
                listing.setProgram(index, next.instructionBytes);
                log(next.failure);
                if (placed) function = function == null ? index.functionAt(address) : containing(address, function.entry());
                else start();
                updateStatus();
                refresh();
                updateChips();
                host.onBusy();
                host.onPlace();
                host.onIndexed();
            });
        });
    }

    private Index readIndex(MintSession active) {
        final List<ProgramFunction> rows = new ArrayList<>();
        ProgramOutline outline = new ProgramOutline();
        Map<Long, EntryReferences> references = Map.of();
        String failure = null;
        int bytes = 4;
        try {
            final int total = active.functionCount();
            long[] entry = new long[PAGE];
            int[] size = new int[PAGE], blocks = new int[PAGE], instructions = new int[PAGE], flags = new int[PAGE];
            String[] names = new String[PAGE];
            for (int offset = 0; offset < total; offset += PAGE) {
                final int got = active.functions(offset, PAGE, entry, size, blocks, instructions, flags, names);
                if (got <= 0) break;
                for (int i = 0; i < got; i++) rows.add(new ProgramFunction(entry[i], size[i], instructions[i], names[i]));
            }
            outline = ProgramOutline.parse(active.outline());
            references = EntryReferences.parse(active.entryReferences());
            if (active.imageSummary().contains("arch=x86")) bytes = 7;
        } catch (RuntimeException e) {
            failure = activity.getString(R.string.ws_functions_failed, e.getMessage());
        }
        final List<TreeNode> tree = SymbolTree.build(rows, outline, count -> activity.getString(R.string.tree_omitted, count));
        return new Index(new ProgramIndex(rows, outline, references), tree, bytes, failure);
    }

    /** The place where the user left the program, or its entry when nobody has looked at it yet. */
    private void start() {
        final long selected = model.selectedAddress(), kept = model.listingAddress();
        final ProgramFunction in = selected == NO_FUNCTION ? null : containing(selected, selected);
        address = kept != 0 ? kept : in != null ? in.entry() : selected != NO_FUNCTION ? selected : index.start();
        function = containing(address, in == null ? NO_FUNCTION : in.entry());
        rangeStart = rangeEnd = 0;
        placed = true;
        if (reopened != null) for (long entry : reopened) if (index.entryAt(entry) != null) remember(index.entryAt(entry));
        reopened = null;
        if (function != null) remember(function);
        model.rememberSelection(function == null ? NO_FUNCTION : function.entry(), address);
        history.move(place(windows.active()));
    }

    /** The function with this entry when it holds the address, because code can belong to several. Otherwise the nearest one. */
    @Nullable
    private ProgramFunction containing(long at, long entry) {
        final ProgramFunction preferred = index.entryAt(entry);
        return preferred != null && preferred.contains(at) ? preferred : index.functionAt(at);
    }

    // -------------------------------------------------------------- navigation

    /** Moves the shared address without a jump, for a choice in the window {@code source}. */
    private void move(long next, @Nullable ProgramFunction in, long start, long end, int source) {
        if (session == null) return;
        set(next, in, start, end);
        history.move(place(windows.active()));
        for (int pane : ORDER) if (pane != source) refresh(pane);
        updateChips();
        host.onPlace();
    }

    private void set(long next, @Nullable ProgramFunction in, long start, long end) {
        revealing = -1;
        address = next;
        function = in;
        rangeStart = start;
        rangeEnd = end;
        model.rememberSelection(in == null ? NO_FUNCTION : in.entry(), next);
        updateStatus();
    }

    /** Goes to an address, in the window that fits it best. Back returns from it. */
    void goTo(long target) {
        final boolean code = index.functionAt(target) != null;
        int pane = windows.active();
        if (pane != Pane.DISASM && !(code && (pane == Pane.C || pane == Pane.IR))) pane = code ? codePane : Pane.DISASM;
        // With several windows on the screen the address is already in one of them.
        if (windows.isDocked() && (windows.isShown(Pane.DISASM) || code && windows.isShown(Pane.C))) pane = windows.active();
        goTo(target, pane);
    }

    /** Goes to an address and brings a window to the front for it. */
    void goTo(long target, int pane) { jump(target, index.functionAt(target), 0, 0, pane, false); }

    /** Goes to what a symbol, a constant or an operand names. */
    void follow(long target) {
        if (index.outline.sectionAt(target) == null && index.functionAt(target) == null) toast(activity.getString(R.string.listing_no_memory, target));
        else goTo(target);
    }

    private void jump(long target, @Nullable ProgramFunction in, long start, long end, int pane, boolean reveal) {
        if (session == null) return;
        if (in != null) remember(in);
        final boolean here = target == address && in == function;
        set(target, in, start, end);
        if (reveal) revealing = pane;
        // With several windows on the screen, only another address is another place.
        if (here && windows.isDocked()) history.move(place(pane));
        else history.push(place(pane));
        windows.select(pane);
        refresh();
        updateChips();
        host.onPlace();
    }

    /** Shows an address in one window, and says there what belongs to it. */
    void showIn(long target, int pane) {
        final ProgramFunction in = containing(target, functionOrAddress());
        if (in == null && pane != Pane.DISASM) {
            host.problem(activity.getString(R.string.ws_pseudo_no_function));
            return;
        }
        if (program[pane]) {
            program[pane] = false;
            windows.window(pane).setChecked(switches[pane], false);
        }
        jump(target, in, 0, 0, pane, pane != Pane.DISASM);
    }

    /** Returns to the place that the last jump started from. False when there was none. */
    boolean back() {
        if (!history.canGoBack()) return false;
        restore(history.back());
        return true;
    }

    void forward() { if (history.canGoForward()) restore(history.forward()); }

    private void restore(@Nullable LocationHistory.Place place) {
        if (place == null || session == null) return;
        set(place.address(), containing(place.address(), place.function()), 0, 0);
        // A window that the user has closed since then stays closed when others show the address.
        if (!windows.isDocked() || windows.isShown(place.pane())) windows.select(place.pane());
        refresh();
        updateChips();
        host.onPlace();
    }

    void nextFunction(boolean previous) {
        final ProgramFunction to = previous ? index.previous(address) : index.next(address);
        if (to != null) goTo(to.entry());
    }

    /**
     * Moves the selection in the window in use. False for a key that means nothing there. A list, a field or a button
     * that has the focus itself keeps its keys.
     */
    boolean onKey(@NonNull KeyEvent event) {
        final int pane = windows.active(), key = event.getKeyCode();
        if (session == null || !placed || !event.hasNoModifiers() || !windows.window(pane).isFocused()) return false;
        return switch (pane) {
            case Pane.DISASM -> listing.onKey(key);
            case Pane.C -> decompile.onKey(key);
            case Pane.IR -> ir.onKey(key);
            case Pane.WRITES -> writes.onKey(key);
            case Pane.LOG -> console.onKey(key);
            case Pane.GRAPH -> stepGraph(key);
            case Pane.FUNCTIONS -> symbols.onKey(key);
            case Pane.SECTIONS -> sections.onKey(key);
            case Pane.TYPES -> types.onKey(key);
            case Pane.BOOKMARKS -> bookmarks.onKey(key);
            case Pane.STRINGS -> strings.onKey(key);
            case Pane.XREFS -> calls.onKey(key);
            default -> false;
        };
    }

    /** The code of the Decompile window while it shows one function, or null. */
    @Nullable
    CodeWindow functionCode() { return function == null || program[Pane.C] || decompile.isSelectable() || decompiledEntry != function.entry() ? null : decompile; }

    // ------------------------------------------------------------------- views

    /** Opens a window. The menus and the toolbar use it. */
    void show(int pane) {
        windows.select(pane);
        refresh(pane);
    }

    /** Switches a window between the whole program and the current function. */
    void setProgram(int pane, boolean whole) {
        program[pane] = whole;
        windows.window(pane).setChecked(switches[pane], whole);
        refresh(pane);
    }

    /** With a text that can be selected, a touch does not move the address. */
    void setSelectable(int pane, boolean selectable) {
        final CodeWindow code = pane == Pane.C ? decompile : ir;
        code.setListener(selectable ? null : new CodeWindow.Listener() {
            @Override public void onLine(int line) { chooseLine(pane, line); }
            @Override public void onMenu(int offset, float x, float y) { host.codeMenu(pane, code, offset, x, y); }
        });
    }

    void refresh() {
        for (int pane : ORDER) refresh(pane);
    }

    /** Loads a window that is on the screen when it shows something else than it should, and marks the address in it. */
    private void refresh(int pane) {
        if (session == null || !placed || !windows.isShown(pane)) return;
        final Subject wanted = subject(pane);
        final boolean same = wanted.equals(shown[pane]);
        if (same && loading[pane] && pane != Pane.DISASM) return;
        switch (pane) {
            case Pane.DISASM -> {
                listing.show(address, rangeStart, rangeEnd, !same);
            }
            case Pane.FUNCTIONS -> {
                if (!same) symbols.show(symbolNodes);
                final long entry = function == null ? NO_FUNCTION : function.entry(), at = address;
                symbols.mark(node -> node.address == entry && node.kind == TreeNode.Kind.FUNCTION || node.address == at && node.kind == TreeNode.Kind.LABEL);
            }
            case Pane.SECTIONS -> {
                if (!same) sections.show(SymbolTree.sections(name, index.outline));
                final ProgramOutline.Section here = index.outline.sectionAt(address);
                sections.mark(node -> here != null && node.address == here.start() && node.title.equals(here.name()));
            }
            case Pane.TYPES -> { if (!same) types.show(ReportTree.types(name, index.outline)); }
            case Pane.BOOKMARKS -> {
                if (!same) {
                    if (index.outline.bookmarks.isEmpty()) bookmarks.message(activity.getString(R.string.bookmarks_empty), 0, null);
                    else bookmarks.show(ReportTree.bookmarks(index.outline));
                }
                bookmarks.mark(node -> node.address == address);
            }
            case Pane.C, Pane.IR, Pane.WRITES -> {
                if (!same) loadCode(pane, wanted);
                else if (pane != Pane.WRITES) markCode(pane);
            }
            case Pane.GRAPH -> {
                if (!same) loadGraph(wanted);
                else markGraph();
            }
            case Pane.XREFS -> { if (!same) loadCallTrees(wanted); }
            case Pane.STRINGS -> {
                if (!same) loadStrings(wanted);
                else strings.mark(node -> node.address == address);
            }
            default -> { }
        }
        // A load compares its own subject with this one, so an equal one must not take its place.
        if (!same) shown[pane] = wanted;
    }

    private Subject subject(int pane) {
        return switch (pane) {
            case Pane.C, Pane.IR, Pane.WRITES, Pane.GRAPH, Pane.STRINGS, Pane.XREFS ->
                    program[pane] ? new Subject(true, 0) : new Subject(false, function == null ? NO_FUNCTION : function.entry());
            default -> new Subject(true, 0);
        };
    }

    /** Runs the work off the screen thread. Its result is shown only when the window still wants it. */
    private <T> void load(int pane, Subject subject, Function<MintSession, T> work, Consumer<T> show) {
        final MintSession active = session;
        shown[pane] = subject;
        loading[pane] = true;
        host.onBusy();
        model.worker().execute(() -> {
            // The user can pass many functions while one of them is decompiled.
            final T result = shown[pane] == subject ? work.apply(active) : null;
            main.post(() -> {
                if (closed || active != session || shown[pane] != subject || result == null) return;
                loading[pane] = false;
                host.onBusy();
                show.accept(result);
            });
        });
    }

    private void readListing(Function<MintSession, ListingWindow.Page> work, Consumer<ListingWindow.Page> show) {
        final MintSession active = session;
        if (active == null) return;
        loading[Pane.DISASM] = true;
        host.onBusy();
        model.worker().execute(() -> {
            ListingWindow.Page page;
            try {
                page = work.apply(active);
            } catch (RuntimeException e) {
                page = new ListingWindow.Page(new ArrayList<>(List.of(ListingRow.note(0, activity.getString(R.string.listing_failed, e.getMessage())))), 0, true);
            }
            final ListingWindow.Page result = page;
            main.post(() -> {
                if (closed || active != session) return;
                loading[Pane.DISASM] = false;
                host.onBusy();
                show.accept(result);
            });
        });
    }

    // -------------------------------------------------------------------- code

    private void setSubject(int pane, Subject subject) {
        final ProgramFunction row = subject.program ? null : index.entryAt(subject.entry);
        windows.window(pane).setSubject(row != null ? row.label() : subject.program ? activity.getString(R.string.window_program) : null);
    }

    private void loadCode(int pane, Subject subject) {
        final CodeWindow code = pane == Pane.C ? decompile : pane == Pane.IR ? ir : writes;
        if (pane == Pane.C) diagnostics.setVisibility(View.GONE);
        if (!subject.program && subject.entry == NO_FUNCTION) {
            shown[pane] = subject;
            loading[pane] = false;
            host.onBusy();
            setSubject(pane, subject);
            code.message(activity.getString(R.string.window_no_function), R.string.window_show_program, () -> setProgram(pane, true));
            return;
        }
        final Map<String, Long> names = index.linkable();
        // The same function again, after an edit or a touch on its tab, stays where the user was reading.
        final CodeWindow.Position kept = subject.equals(codeSubjects[pane]) ? code.position() : null;
        load(pane, subject, active -> readCode(active, pane, subject, names), result -> {
            codeSubjects[pane] = subject;
            setSubject(pane, subject);
            code.show(result.text);
            if (pane == Pane.C) {
                decompiled = result;
                decompiledEntry = subject.entry;
                showDiagnosticsButton(result.view, subject.entry);
            } else if (pane == Pane.IR) {
                lifted = result;
                liftedEntry = subject.entry;
            }
            if (kept != null) code.restore(kept);
            if (pane != Pane.WRITES && !subject.program) markCode(pane);
        });
    }

    /** What each code window showed last, to keep its place when it is loaded again. */
    private final Subject[] codeSubjects = new Subject[GhidraWindows.COUNT];

    private Code readCode(MintSession active, int pane, Subject subject, Map<String, Long> names) {
        String body;
        MintSession.DecompileView view = null;
        try {
            if (pane == Pane.IR) body = subject.program ? active.programCoverage() : active.functionIr(subject.entry);
            else if (pane == Pane.WRITES) body = subject.program ? active.programWrites() : active.writeMap(subject.entry);
            else if (subject.program) body = active.programPrototypes();
            else {
                view = active.decompileResult(subject.entry);
                final int headerEnd = view.report.indexOf('\n');
                body = headerEnd < 0 ? view.report : statusLine(view.status, view.scope) + view.report.substring(headerEnd);
            }
        } catch (RuntimeException e) {
            body = activity.getString(subject.program ? R.string.ws_general_report_failed
                    : pane == Pane.WRITES ? R.string.ws_writes_failed : R.string.ws_decompile_failed, e.getMessage());
            if (pane == Pane.C && !subject.program) body = statusLine(MintSession.DecompilationStatus.ERROR,
                    new MintSession.CompletenessScope("decompile", "unlisted", "unlisted", "unlisted")) + "\n" + body;
        }
        if (body == null || body.isEmpty()) body = activity.getString(R.string.ws_no_output);
        final CharSequence coloured = highlighter.code(body);
        if (pane == Pane.WRITES) return new Code(coloured, null, null, null, null);
        final SpannableStringBuilder linked = link(coloured, names);
        if (pane == Pane.IR) return new Code(linked, null, null, null, subject.program ? null : SourceMap.irAddresses(body));
        if (view == null) return new Code(linked, null, null, null, null);
        final SourceMap map = SourceMap.parse(view.anchors);
        final String[] lines = body.split("\n", -1);
        final SourceMap.Row[] rows = map.rowsByLine(lines.length);
        linkStatements(linked, lines, rows, subject.entry);
        return new Code(linked, view, map, rows, null);
    }

    private String statusLine(MintSession.DecompilationStatus status, MintSession.CompletenessScope scope) {
        return activity.getString(R.string.ws_decompile_status_line, activity.getString(WorkspaceActivity.decompileStatusLabel(status)), scope.analysis, scope.cell);
    }

    private void showDiagnosticsButton(@Nullable MintSession.DecompileView view, long entry) {
        final boolean any = view != null && view.status != MintSession.DecompilationStatus.COMPLETE && !view.diagnostics.isEmpty();
        diagnostics.setVisibility(any ? View.VISIBLE : View.GONE);
        if (!any) return;
        diagnostics.setText(view.status == MintSession.DecompilationStatus.PARTIAL ? R.string.ws_decompile_why_partial : R.string.ws_decompile_details);
        diagnostics.setOnClickListener(button -> host.showDiagnostics(view, entry));
    }

    /** True while the Decompile window shows this result for this function. */
    boolean isDecompiled(@NonNull MintSession.DecompileView view, long entry) {
        return !closed && session != null && session == model.session() && decompiled != null && decompiled.view == view && decompiledEntry == entry;
    }

    /** Links the names of functions and the constants to their addresses. */
    private SpannableStringBuilder link(CharSequence source, Map<String, Long> names) {
        final SpannableStringBuilder out = new SpannableStringBuilder(source);
        final Matcher words = WORD.matcher(source);
        while (words.find()) {
            final Long target = names.get(words.group());
            if (target != null) out.setSpan(new Link(target), words.start(), words.end(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        final Matcher constants = CONSTANT.matcher(source);
        while (constants.find()) {
            try {
                out.setSpan(new Link(Long.parseUnsignedLong(constants.group().substring(2), 16)), constants.start(), constants.end(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            } catch (NumberFormatException ignored) {
                // Wider than an address.
            }
        }
        return out;
    }

    private final class Link extends ClickableSpan {
        private final long target;

        Link(long target) { this.target = target; }
        @Override public void onClick(@NonNull View widget) { follow(target); }
    }

    /** Where the symbol or the constant at an offset of a code window leads, or -1. */
    static long targetAt(@NonNull CodeWindow code, int offset) {
        for (ClickableSpan link : ((Spanned) code.text.getText()).getSpans(offset, offset, ClickableSpan.class)) if (link instanceof Link named) return named.target;
        return -1;
    }

    /** The rest of a statement, outside of its links, opens the instructions that contributed to it. */
    private void linkStatements(SpannableStringBuilder linked, String[] lines, SourceMap.Row[] rows, long entry) {
        int offset = 0;
        for (int line = 0; line < lines.length; ++line) {
            final int lineEnd = offset + lines[line].length();
            final SourceMap.Row row = rows[line];
            if (row != null && !lines[line].trim().isEmpty()) {
                int cursor = offset;
                while (cursor < lineEnd) {
                    final int next = linked.nextSpanTransition(cursor, lineEnd, ClickableSpan.class);
                    if (linked.getSpans(cursor, next, ClickableSpan.class).length == 0) {
                        linked.setSpan(new ClickableSpan() {
                            @Override public void onClick(@NonNull View widget) { showInstructions(entry, row.start, row.end); }
                            // Keep syntax colours and the emphasis of the links.
                            @Override public void updateDrawState(@NonNull TextPaint paint) {}
                        }, cursor, next, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                    }
                    cursor = next;
                }
            }
            offset = lineEnd + 1;
        }
    }

    /** Shows the instructions of a statement in the Listing. */
    void showInstructions(long entry, long start, long end) { jump(start, index.entryAt(entry), start, end, Pane.DISASM, false); }

    private void chooseLine(int pane, int line) {
        final Code code = pane == Pane.C ? decompiled : lifted;
        if (code == null) return;
        final BitSet lines = new BitSet();
        lines.set(line);
        (pane == Pane.C ? decompile : ir).mark(lines, false);
        if (code.rows != null && line < code.rows.length && code.rows[line] != null) {
            final SourceMap.Row row = code.rows[line];
            move(row.start, index.entryAt(decompiledEntry), row.start, row.end, pane);
        } else if (code.addresses != null && line < code.addresses.length && code.addresses[line] != -1) {
            move(code.addresses[line], index.entryAt(liftedEntry), 0, 0, pane);
        }
    }

    private void markCode(int pane) {
        final Code code = pane == Pane.C ? decompiled : lifted;
        if (program[pane] || code == null || (pane == Pane.C ? code.map == null : code.addresses == null)) return;
        final CodeWindow window = pane == Pane.C ? decompile : ir;
        final SourceMap.Lines found = pane == Pane.C ? code.map.linesFor(address) : SourceMap.irLines(code.text.toString(), address);
        window.mark(found.lines, true);
        if (revealing != pane) return;
        revealing = -1;
        final int first = found.lines.nextSetBit(0), last = found.lines.length();
        toast(first < 0 ? activity.getString(pane == Pane.IR ? R.string.ws_ir_no_mapping : R.string.decompile_no_mapping)
                : pane == Pane.IR ? activity.getString(found.exact ? R.string.ws_ir_lines : R.string.ws_ir_block, first + 1, last)
                : !found.exact ? activity.getString(R.string.decompile_block, first + 1, last)
                : first + 1 == last ? activity.getString(R.string.decompile_line, last)
                : activity.getString(R.string.decompile_lines, first + 1, last));
    }

    // ------------------------------------------------------------------- graph

    private void loadGraph(Subject subject) {
        windows.window(Pane.GRAPH).findViewById(R.id.placeholder).setVisibility(View.GONE);
        blocks = List.of();
        graphAddresses = new long[0];
        if (!subject.program && subject.entry == NO_FUNCTION) {
            loading[Pane.GRAPH] = false;
            host.onBusy();
            setSubject(Pane.GRAPH, subject);
            graph.setNodes(new ArrayList<>());
            TreeWindow.placeholder(windows.window(Pane.GRAPH), activity.getString(R.string.window_no_function), R.string.window_show_calls, () -> setProgram(Pane.GRAPH, true));
            return;
        }
        final ProgramIndex names = index;
        load(Pane.GRAPH, subject, active -> {
            try {
                return subject.program ? readCallGraph(active, names) : readFlow(active, names, subject.entry);
            } catch (RuntimeException e) {
                final String failure = activity.getString(subject.program ? R.string.ws_calls_failed : R.string.ws_cfg_failed, e.getMessage());
                main.post(() -> log(failure));
                return new Graph(new ArrayList<>(), List.of(), 0);
            }
        }, result -> {
            setSubject(Pane.GRAPH, subject);
            blocks = result.blocks;
            graphAddresses = result.nodes.stream().flatMapToLong(node -> node.addresses == null ? LongStream.of(node.address) : Arrays.stream(node.addresses))
                    .sorted().distinct().toArray();
            graph.setNodes(result.nodes);
            if (result.dropped > 0) log(activity.getString(R.string.ws_calls_limit, CALL_GRAPH_LIMIT, result.dropped));
            if (result.nodes.isEmpty() && subject.program) TreeWindow.placeholder(windows.window(Pane.GRAPH), activity.getString(R.string.call_graph_empty), 0, null);
            markGraph();
        });
    }

    /** The blocks of a function with their instructions, as in Ghidra. A very large function shows the blocks alone. */
    private Graph readFlow(MintSession active, ProgramIndex names, long entry) {
        final List<GraphView.Node> nodes = new ArrayList<>();
        final List<Block> blocks = new ArrayList<>();
        final ProgramFunction function = names.entryAt(entry);
        final boolean code = function != null && function.instructions() <= GRAPH_CODE_LIMIT;
        for (String row : active.cfg(entry).split("\\R")) {
            final String[] fields = row.trim().split("\\s+");
            if (fields.length < 3) continue;
            final int id = Integer.parseInt(fields[0]);
            final long start = Long.parseUnsignedLong(fields[1]), end = Long.parseUnsignedLong(fields[2]);
            final GraphView.Node node = new GraphView.Node(id, String.format(Locale.US, "B%d  %x-%x", id, start, end));
            node.address = start;
            for (int i = 3; i < fields.length; ++i) node.successors.add(Integer.parseInt(fields[i]));
            if (code) describeBlock(node, ListingWindow.rows(active, names, start, end));
            nodes.add(node);
            blocks.add(new Block(id, start, end));
        }
        return new Graph(nodes, blocks, 0);
    }

    private void describeBlock(GraphView.Node node, List<ListingRow> rows) {
        final SpannableStringBuilder text = new SpannableStringBuilder();
        final long[] addresses = new long[rows.size()];
        int count = 0;
        for (ListingRow row : rows) {
            if (row.isHeading()) continue;
            if (count > 0) text.append('\n');
            addresses[count++] = row.address();
            final String line = cut(TreeNode.hex(row.address()) + "  " + row.text(), GRAPH_COLUMNS);
            final int left = GRAPH_COLUMNS - line.length() - 3;
            text.append(highlighter.assembly(line, row.comment().isEmpty() || left < 8 ? null : cut("; " + row.comment(), left)));
        }
        if (count == 0) return;
        node.code = text;
        node.addresses = Arrays.copyOf(addresses, count);
    }

    private static String cut(String text, int most) { return text.length() <= most ? text : text.substring(0, most - 1) + "…"; }

    /** The call graph of the program: one node per function, one edge per direct call. */
    private static Graph readCallGraph(MintSession active, ProgramIndex names) {
        final List<GraphView.Node> nodes = new ArrayList<>();
        final List<Block> blocks = new ArrayList<>();
        for (String row : active.callGraph().split("\\R")) {
            final String[] fields = row.trim().split("\\s+");
            if (fields.length < 2) continue;
            final long entry = Long.parseUnsignedLong(fields[1]);
            final ProgramFunction function = names.entryAt(entry);
            final GraphView.Node node = new GraphView.Node(Integer.parseInt(fields[0]), function == null ? String.format(Locale.US, "sub_%x", entry) : function.label());
            node.address = entry;
            for (int i = 2; i < fields.length; i++) node.successors.add(Integer.parseInt(fields[i]));
            nodes.add(node);
        }
        final int dropped = cap(nodes);
        for (GraphView.Node node : nodes) blocks.add(new Block(node.id, node.address, node.address));
        return new Graph(nodes, blocks, dropped);
    }

    /**
     * Trims the graph to {@link #CALL_GRAPH_LIMIT} nodes, keeping the best connected ones, and returns how many were
     * removed. Edges into removed nodes go with them, so what is left is a real subgraph.
     */
    private static int cap(List<GraphView.Node> nodes) {
        if (nodes.size() <= CALL_GRAPH_LIMIT) return 0;
        final Map<Integer, Integer> degree = new HashMap<>();
        for (GraphView.Node node : nodes) {
            degree.merge(node.id, node.successors.size(), Integer::sum);
            for (Integer target : node.successors) degree.merge(target, 1, Integer::sum);
        }
        final List<GraphView.Node> ranked = new ArrayList<>(nodes);
        Collections.sort(ranked, (a, b) -> Integer.compare(degree.getOrDefault(b.id, 0), degree.getOrDefault(a.id, 0)));
        final Set<Integer> keep = new HashSet<>();
        for (int i = 0; i < CALL_GRAPH_LIMIT; i++) keep.add(ranked.get(i).id);
        final int removed = nodes.size() - keep.size();
        for (Iterator<GraphView.Node> it = nodes.iterator(); it.hasNext(); ) {
            final GraphView.Node node = it.next();
            if (keep.contains(node.id)) node.successors.removeIf(target -> !keep.contains(target));
            else it.remove();
        }
        return removed;
    }

    /** The arrow keys go from instruction to instruction, or from function to function in the call graph. */
    private boolean stepGraph(int key) {
        final int by = key == KeyEvent.KEYCODE_DPAD_UP ? -1 : key == KeyEvent.KEYCODE_DPAD_DOWN ? 1 : 0;
        if (by == 0) return false;
        final int found = Arrays.binarySearch(graphAddresses, program[Pane.GRAPH] && function != null ? function.entry() : address);
        final int next = found >= 0 ? found + by : by > 0 ? -found - 1 : -found - 2;
        if (next < 0 || next >= graphAddresses.length) return true;
        if (program[Pane.GRAPH]) goTo(graphAddresses[next], Pane.GRAPH);
        else {
            move(graphAddresses[next], function, 0, 0, Pane.GRAPH);
            markGraph();
        }
        return true;
    }

    private void markGraph() {
        final long at = program[Pane.GRAPH] && function != null ? function.entry() : address;
        final List<Integer> found = new ArrayList<>();
        for (Block block : blocks) {
            if (block.start == at || Long.compareUnsigned(at, block.start) >= 0 && Long.compareUnsigned(at, block.end) < 0) found.add(block.id);
        }
        // Overlapping blocks share the instruction; the first is shown and all are named.
        if (revealing != Pane.GRAPH) {
            graph.mark(found.isEmpty() ? -1 : found.get(0), at);
            return;
        }
        revealing = -1;
        if (!found.isEmpty()) graph.focus(found.get(0), at);
        toast(found.isEmpty() ? activity.getString(R.string.ws_cfg_no_mapping) : activity.getString(R.string.ws_cfg_blocks, found.toString().replaceAll("[\\[\\]]", "")));
    }

    // ------------------------------------------------------------- other lists

    private void loadStrings(Subject subject) {
        if (!subject.program && subject.entry == NO_FUNCTION) {
            loading[Pane.STRINGS] = false;
            host.onBusy();
            setSubject(Pane.STRINGS, subject);
            strings.message(activity.getString(R.string.window_no_function), R.string.window_show_program, () -> setProgram(Pane.STRINGS, true));
            return;
        }
        load(Pane.STRINGS, subject, active -> {
            try {
                return String.valueOf(active.strings(subject.program ? 0 : subject.entry));
            } catch (RuntimeException e) {
                return activity.getString(R.string.ws_strings_failed, e.getMessage());
            }
        }, report -> {
            setSubject(Pane.STRINGS, subject.program ? new Subject(false, NO_FUNCTION) : subject);
            final List<TreeNode> rows = ReportTree.strings(report);
            final long all = ReportTree.allStrings(report);
            if (all > 0) rows.add(TreeNode.leaf(TreeNode.Kind.NOTE, "…", activity.getString(R.string.tree_omitted, all - rows.size()), "", TreeNode.NO_ADDRESS));
            // Without a row the report itself says why there is none.
            if (rows.isEmpty()) strings.message(report.startsWith("/*") ? activity.getString(R.string.strings_empty) : report.trim(), 0, null);
            else strings.show(rows);
        });
    }

    private void loadCallTrees(Subject subject) {
        if (subject.entry == NO_FUNCTION) {
            loading[Pane.XREFS] = false;
            host.onBusy();
            setSubject(Pane.XREFS, subject);
            calls.message(activity.getString(R.string.window_no_function), 0, null);
            return;
        }
        final ProgramIndex names = index;
        load(Pane.XREFS, subject, active -> readXrefs(active, subject.entry), report -> {
            setSubject(Pane.XREFS, subject);
            final String key = TreeNode.hex(subject.entry);
            final TreeNode in = TreeNode.folder(TreeNode.Kind.FOLDER, "in/" + key, activity.getString(R.string.calls_incoming), "");
            final TreeNode out = TreeNode.folder(TreeNode.Kind.FOLDER, "out/" + key, activity.getString(R.string.calls_outgoing), "");
            callers(report, in.id, names).forEach(in::add);
            callees(report, out.id).forEach(out::add);
            calls.open(in.id);
            calls.open(out.id);
            calls.show(List.of(in, out));
        });
    }

    private void loadCalls(TreeNode node) {
        final Subject subject = shown[Pane.XREFS];
        final MintSession active = session;
        final ProgramIndex names = index;
        if (subject == null || active == null) return;
        model.worker().execute(() -> {
            final String report = readXrefs(active, node.address);
            main.post(() -> {
                if (closed || active != session || shown[Pane.XREFS] != subject) return;
                calls.loaded(node, node.kind == TreeNode.Kind.CALL_IN ? callers(report, node.id, names) : callees(report, node.id));
            });
        });
    }

    private String readXrefs(MintSession active, long at) {
        try {
            return String.valueOf(active.xrefs(at));
        } catch (RuntimeException e) {
            return activity.getString(R.string.ws_xrefs_failed, e.getMessage());
        }
    }

    private List<TreeNode> callers(String report, String parent, ProgramIndex names) {
        final List<TreeNode> out = ReportTree.callers(report, parent, names::functionAt);
        if (out.isEmpty()) out.add(note(parent, activity.getString(report.startsWith("/*") || report.isEmpty() ? R.string.calls_no_callers : R.string.calls_unavailable)));
        return out;
    }

    private List<TreeNode> callees(String report, String parent) {
        final List<TreeNode> out = ReportTree.callees(report, parent);
        final long unknown = ReportTree.unknownCallees(report);
        if (unknown > 0) out.add(note(parent, activity.getResources().getQuantityString(R.plurals.calls_unknown, (int) unknown, unknown)));
        if (out.isEmpty()) out.add(note(parent, activity.getString(report.startsWith("/*") || report.isEmpty() ? R.string.calls_no_callees : R.string.calls_unavailable)));
        return out;
    }

    private static TreeNode note(String parent, String text) { return TreeNode.leaf(TreeNode.Kind.NOTE, parent + "/…", text, "", TreeNode.NO_ADDRESS); }

    // -------------------------------------------------------- log, chips, status

    void log(@Nullable String message) {
        if (message == null || message.isEmpty()) return;
        log.append(message);
        console.show(log.text());
        console.scrollToEnd();
    }

    private void remember(ProgramFunction row) {
        if (open.contains(row.entry())) return;
        open.add(row.entry());
        if (open.size() > MOST_OPEN) open.remove(0);
    }

    /** One chip per function that the user went to, because a session is several functions at once. */
    private void updateChips() {
        open.removeIf(entry -> index.entryAt(entry) == null);
        final ChipGroup chips = activity.findViewById(R.id.open_functions);
        // A phone has no line to spare for the name that the title of the window already shows.
        activity.findViewById(R.id.open_scroll).setVisibility(open.size() > (windows.isDocked() ? 0 : 1) ? View.VISIBLE : View.GONE);
        final List<Long> present = new ArrayList<>();
        for (int i = 0; i < chips.getChildCount(); i++) present.add((Long) chips.getChildAt(i).getTag());
        if (!present.equals(open)) {
            chips.removeAllViews();
            for (long entry : open) {
                final Chip chip = new Chip(activity);
                chip.setTag(entry);
                // A C++ name can be longer than the screen is wide.
                chip.setMaxWidth(Math.round(CHIP_WIDTH_DP * activity.getResources().getDisplayMetrics().density));
                chip.setEllipsize(TextUtils.TruncateAt.END);
                chip.setCheckable(true);
                chip.setCloseIconVisible(true);
                chip.setCloseIconContentDescription(activity.getString(R.string.window_close_function));
                chip.setOnClickListener(view -> {
                    if (function == null || function.entry() != entry) goTo(entry);
                    else chip.setChecked(true);
                });
                chip.setOnCloseIconClickListener(view -> closeFunction(entry));
                chips.addView(chip);
            }
        }
        for (int i = 0; i < chips.getChildCount(); i++) {
            final Chip chip = (Chip) chips.getChildAt(i);
            final ProgramFunction row = index.entryAt((Long) chip.getTag());
            if (row != null) chip.setText(row.label());
            final boolean current = function != null && function == row;
            if (current && !chip.isChecked())
                OneShotPreDrawListener.add(chip, () -> chip.requestRectangleOnScreen(new Rect(0, 0, chip.getWidth(), chip.getHeight())));
            chip.setChecked(current);
        }
    }

    /** Closes one function. Its neighbour takes over, because closing one of several is not a request to stop reading. */
    private void closeFunction(long entry) {
        final int at = open.indexOf(entry);
        if (at < 0) return;
        open.remove(at);
        if (function != null && function.entry() == entry && !open.isEmpty()) goTo(open.get(Math.min(at, open.size() - 1)));
        else updateChips();
    }

    private void updateStatus() {
        final View bar = activity.findViewById(R.id.status_bar);
        bar.setVisibility(placed ? View.VISIBLE : View.GONE);
        if (!placed) return;
        final ListingRow row = listing.rowAt(address);
        final ProgramOutline.Section section = index.outline.sectionAt(address);
        ((TextView) activity.findViewById(R.id.status_address)).setText(TreeNode.hex(address));
        ((TextView) activity.findViewById(R.id.status_function)).setText(function != null ? function.label() : section != null ? section.name() : "");
        ((TextView) activity.findViewById(R.id.status_instruction)).setText(row == null ? "" : row.text());
    }

    private void toast(String text) { Toast.makeText(activity, text, Toast.LENGTH_SHORT).show(); }
}
