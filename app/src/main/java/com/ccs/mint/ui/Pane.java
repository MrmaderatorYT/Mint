package com.ccs.mint.ui;

import com.ccs.mint.R;

/**
 * The workspace destinations, in the order the tab strip shows them.
 *
 * <p>Small integers rather than {@code R.id} values, because a pane survives in
 * saved instance state and in the ViewModel. Resource identifiers are only stable
 * within one build of the app; a value written by one build and read back by the
 * next would silently select a different pane.
 */
final class Pane {

    static final int FUNCTIONS = 0;
    static final int DISASM = 1;
    static final int IR = 2;
    static final int C = 3;
    static final int GRAPH = 4;
    static final int WRITES = 5;
    static final int XREFS = 6;
    static final int STRINGS = 7;
    static final int LOG = 8;
    // Windows of the Ghidra look, which have no tab.
    static final int SECTIONS = 9;
    static final int TYPES = 10;
    static final int BOOKMARKS = 11;
    static final int MEMORY = 12;

    /** Tab labels, indexed by pane. */
    static final int[] TITLES = {
            R.string.pane_functions,
            R.string.pane_disasm,
            R.string.pane_ir,
            R.string.pane_c,
            R.string.pane_graph,
            R.string.pane_writes,
            R.string.pane_xrefs,
            R.string.pane_strings,
            R.string.pane_log,
    };

    static final int COUNT = TITLES.length;

    static boolean valid(int pane) {
        return pane >= 0 && pane < COUNT;
    }

    private Pane() {}
}
