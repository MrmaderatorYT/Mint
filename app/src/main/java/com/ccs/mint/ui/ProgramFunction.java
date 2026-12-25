package com.ccs.mint.ui;

import androidx.annotation.NonNull;

/** One analyzed function, as the windows list it. {@link ProgramIndex} knows where its code is. */
record ProgramFunction(long entry, int size, int instructions, String name) {
    @NonNull
    String label() { return name == null || name.isEmpty() ? "sub_" + Long.toHexString(entry) : name; }
}
