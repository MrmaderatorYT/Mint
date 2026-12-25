package com.ccs.mint.ui;

import androidx.annotation.NonNull;

import java.util.Locale;

/** One analyzed function, as the windows list it. */
record ProgramFunction(long entry, int size, int instructions, String name) {
    @NonNull
    String label() { return name == null || name.isEmpty() ? String.format(Locale.US, "sub_%x", entry) : name; }

    boolean contains(long address) { return Long.compareUnsigned(address - entry, Math.max(1, size)) < 0; }
}
