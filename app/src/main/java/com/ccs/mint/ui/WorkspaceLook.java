package com.ccs.mint.ui;

import android.content.Context;
import android.content.SharedPreferences;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.RelativeSizeSpan;
import android.view.View;
import android.widget.RadioGroup;
import android.widget.ScrollView;

import androidx.annotation.NonNull;
import androidx.annotation.StringRes;
import androidx.appcompat.app.AlertDialog;

import com.ccs.mint.R;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.radiobutton.MaterialRadioButton;

import java.util.Map;

/** The looks of the workspace. The user chooses one, and it stays for every program. */
enum WorkspaceLook {
    /** One view at a time, each with a tab. */
    TABS("tabs", R.string.look_tabs, R.string.look_tabs_views, Pane.TITLES, Map.of()),
    /** The windows, menus and keys of Ghidra. */
    GHIDRA("ghidra", R.string.look_ghidra, R.string.look_ghidra_views, GhidraWindows.TITLES, Map.ofEntries(
            Map.entry(R.string.pane_disasm, R.string.window_listing),
            Map.entry(R.string.pane_c, R.string.window_decompile),
            Map.entry(R.string.ws_memory_blocks, R.string.window_memory_map),
            Map.entry(R.string.ws_layout_help, R.string.ghidra_ws_layout_help),
            Map.entry(R.string.ws_decompile_action_listing, R.string.ghidra_ws_decompile_action_listing),
            Map.entry(R.string.ws_decompile_action_cfg, R.string.ghidra_ws_decompile_action_cfg),
            Map.entry(R.string.ws_decompile_action_type, R.string.ghidra_ws_decompile_action_type),
            Map.entry(R.string.ws_decompile_action_budget, R.string.ghidra_ws_decompile_action_budget),
            Map.entry(R.string.ws_no_pseudo_report, R.string.ghidra_ws_no_pseudo_report),
            Map.entry(R.string.ws_pseudo_pick_function, R.string.ghidra_ws_pseudo_pick_function),
            Map.entry(R.string.ws_pseudo_export_failed, R.string.ghidra_ws_pseudo_export_failed),
            Map.entry(R.string.ws_pseudo_export_interrupted, R.string.ghidra_ws_pseudo_export_interrupted),
            Map.entry(R.string.ws_pseudo_exported, R.string.ghidra_ws_pseudo_exported),
            Map.entry(R.string.lesson_workspace_reference, R.string.ghidra_lesson_workspace_reference),
            Map.entry(R.string.lesson_arithmetic_first, R.string.ghidra_lesson_arithmetic_first),
            Map.entry(R.string.lesson_arithmetic_second, R.string.ghidra_lesson_arithmetic_second),
            Map.entry(R.string.lesson_arithmetic_third, R.string.ghidra_lesson_arithmetic_third),
            Map.entry(R.string.lesson_branch_second, R.string.ghidra_lesson_branch_second),
            Map.entry(R.string.lesson_branch_third, R.string.ghidra_lesson_branch_third),
            Map.entry(R.string.lesson_records_second, R.string.ghidra_lesson_records_second),
            Map.entry(R.string.lesson_records_third, R.string.ghidra_lesson_records_third),
            Map.entry(R.string.lesson_loop_second, R.string.ghidra_lesson_loop_second),
            Map.entry(R.string.lesson_loop_third, R.string.ghidra_lesson_loop_third),
            Map.entry(R.string.lesson_calls_second, R.string.ghidra_lesson_calls_second),
            Map.entry(R.string.lesson_strings_second, R.string.ghidra_lesson_strings_second),
            Map.entry(R.string.lesson_strings_third, R.string.ghidra_lesson_strings_third),
            Map.entry(R.string.lesson_strings_hint, R.string.ghidra_lesson_strings_hint)));

    private static final String KEY = "workspace_look";

    /** Saved in the settings, so it must not change. */
    private final String id;
    @StringRes final int label;
    /** The names of the views, by which a person recognizes the look. */
    @StringRes private final int views;
    /** The name of each view, by the numbers of {@link Pane}. */
    private final int[] titles;
    /** For a text that names a view of the tabs, the one with the name that the view has here. */
    private final Map<Integer, Integer> texts;

    WorkspaceLook(String id, @StringRes int label, @StringRes int views, int[] titles, Map<Integer, Integer> texts) {
        this.id = id;
        this.label = label;
        this.views = views;
        this.titles = titles;
        this.texts = texts;
    }

    @StringRes int title(int pane) { return titles[pane]; }

    /** The text of this look for one of the tabs. Most texts name no view and are the same in every look. */
    @StringRes int text(@StringRes int text) { return texts.getOrDefault(text, text); }

    @NonNull
    static WorkspaceLook of(@NonNull Context context) { return named(settings(context).getString(KEY, null)); }

    /** The look with this saved name. A setting that no look has any more is like none. */
    @NonNull
    static WorkspaceLook named(String id) {
        for (WorkspaceLook look : values()) if (look.id.equals(id)) return look;
        return TABS;
    }

    void save(@NonNull Context context) { settings(context).edit().putString(KEY, id).apply(); }

    private static SharedPreferences settings(Context context) { return context.getSharedPreferences("mint_ui", Context.MODE_PRIVATE); }

    /** Asks for a look. {@code changed} runs when the user took another one than before. */
    static void choose(@NonNull Context context, @NonNull Runnable changed) {
        final float density = context.getResources().getDisplayMetrics().density;
        final int space = Math.round(8 * density);
        // The list of a dialog cuts entries of several lines on a narrow screen.
        final RadioGroup looks = new RadioGroup(context);
        looks.setPadding(2 * space, space, 3 * space, 0);
        final ScrollView scroll = new ScrollView(context);
        scroll.addView(looks);
        final AlertDialog dialog = new MaterialAlertDialogBuilder(context).setTitle(R.string.look_title).setView(scroll)
                .setNegativeButton(android.R.string.cancel, null).create();
        final WorkspaceLook present = of(context);
        for (WorkspaceLook look : values()) {
            final MaterialRadioButton button = new MaterialRadioButton(context);
            button.setId(View.generateViewId());
            button.setText(look.describe(context));
            button.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge);
            button.setPadding(space, space, 0, space);
            button.setChecked(look == present);
            button.setOnClickListener(view -> {
                dialog.dismiss();
                if (look == present) return;
                look.save(context);
                changed.run();
            });
            looks.addView(button, new RadioGroup.LayoutParams(RadioGroup.LayoutParams.MATCH_PARENT, RadioGroup.LayoutParams.WRAP_CONTENT));
        }
        dialog.show();
    }

    private CharSequence describe(Context context) {
        final SpannableStringBuilder out = new SpannableStringBuilder(context.getString(label)).append('\n');
        final int start = out.length();
        out.append(context.getString(views));
        out.setSpan(new RelativeSizeSpan(0.8f), start, out.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        out.setSpan(new ForegroundColorSpan(MaterialColors.getColor(context, com.google.android.material.R.attr.colorOnSurfaceVariant, 0)),
                start, out.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return out;
    }
}
