package com.ccs.mint.ui;

import androidx.annotation.NonNull;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What the pseudo-C of a function says about the function itself, so that a dialog can start from it. */
final class ShownCode {
    /** The line at the left edge that opens the body: a type, the name, and the parameters in one pair of parentheses. */
    private static final Pattern SIGNATURE = Pattern.compile("(?m)^(\\w[\\w *]*[ *])(\\w+)(\\([^()]*\\)) \\{$");

    /** The signature as the engine reads it, which is without the name: {@code uint64_t(uint64_t a_x0)}. */
    @NonNull
    static String prototype(@NonNull String code) {
        final Matcher signature = SIGNATURE.matcher(code);
        return signature.find() ? signature.group(1).trim() + signature.group(3) : "";
    }

    /** True for a name between the parentheses of the signature. The engine keeps it there and not with the variables. */
    static boolean isParameter(@NonNull String code, @NonNull String name) {
        return Pattern.compile("\\b" + Pattern.quote(name) + "\\b(?=[,)])").matcher(prototype(code)).find();
    }

    /** The type in front of the declaration of a variable, or an empty text. */
    @NonNull
    static String typeOf(@NonNull String code, @NonNull String variable) {
        final Matcher declaration = Pattern.compile("(?m)^\\s+(?!return\\b|goto\\b)([A-Za-z_][\\w *]*[ *])" + Pattern.quote(variable) + "(?:;| = )").matcher(code);
        return declaration.find() ? declaration.group(1).trim() : "";
    }

    private ShownCode() {}
}
