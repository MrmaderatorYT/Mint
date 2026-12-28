package com.ccs.mint.ui;

import com.ccs.mint.R;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/** Local availability hints. Native commands must still check the current target at execution. */
final class DebuggerActions {
    private final Set<String> state;

    DebuggerActions(String flags) {
        state = new HashSet<>(Arrays.asList(flags.trim().split(" +")));
    }

    int disabledReason(int action) {
        if (action == 0 || action == 1) return 0;
        if (!state.contains("connected")) return R.string.debug_needs_connection;
        if (action == 11) return 0;
        if (action == 2) return state.contains("attach") ? 0 : R.string.debug_needs_adapter;
        if (action == 9) return state.contains("running") ? 0 : R.string.debug_needs_running;
        if (action == 10) return state.contains("wait") ? 0 : R.string.debug_no_wait;
        if (!state.contains("stopped")) return R.string.debug_needs_stop;
        if ((action == 4 && !state.contains("read")) ||
                ((action == 5 || action == 6) && !state.contains("breakpoints")) ||
                (action == 7 && !state.contains("step")) ||
                (action == 13 && !state.contains("stack")) ||
                (action == 14 && !state.contains("modules")) ||
                (action == 17 && !state.contains("layout"))) return R.string.debug_not_advertised;
        if ((action == 4 || action == 5 || action == 6 || action == 16 || action == 18)
                && !state.contains("mapped")) return R.string.debug_needs_map;
        if ((action == 3 || action == 7 || action == 8 || action == 16 || action == 17)
                && state.contains("select-thread")) return R.string.debug_needs_thread;
        return 0;
    }
}
