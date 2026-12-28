package com.ccs.mint.ui;

import android.content.Context;
import android.graphics.drawable.GradientDrawable;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.core.view.ViewCompat;

import com.ccs.mint.R;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.slider.Slider;
import com.google.android.material.textfield.MaterialAutoCompleteTextView;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.util.function.Consumer;
import java.util.function.IntConsumer;

/** Edits a draft. The saved rule and the active preferences stay untouched until Save. */
final class PowerRuleEditor {
    private static final int[] COMPARISONS = {
            R.string.rule_any_level, R.string.rule_below, R.string.rule_at_most,
            R.string.rule_equal, R.string.rule_at_least, R.string.rule_above
    };
    private static final String[] OPERATORS = {"", "<", "≤", "=", "≥", ">"};
    private static final int[] SUPPLIES = {
            R.string.rule_any_supply, R.string.rule_plugged, R.string.rule_unplugged,
            R.string.rule_charging, R.string.rule_system_saver
    };
    // The first option leaves the base setting unchanged (stored as -1).
    private static final int[] PROFILES = {
            R.string.rule_unchanged, R.string.settings_power_system, R.string.settings_power_balanced,
            R.string.settings_power_saver, R.string.settings_power_performance
    };
    private static final int[] THEMES = {
            R.string.rule_unchanged, R.string.settings_theme_system, R.string.settings_theme_light,
            R.string.settings_theme_dark, R.string.settings_theme_oled
    };

    private final Context context;
    private final LinearLayout body;
    private final LinearLayout threshold;
    private final TextInputEditText name;
    private final TextInputEditText percent;
    private final Slider slider;
    private final TextView preview;
    private final AlertDialog dialog;
    private final boolean enabled;
    private int comparison, supply, power, theme;

    static void show(MintActivity context, PowerRules.Rule existing, boolean adding, Consumer<PowerRules.Rule> onSave) {
        PowerRules.Rule initial = existing != null ? existing
                : new PowerRules.Rule("", true, PowerRules.GT, 50, PowerRules.ANY, 1, PowerRules.UNCHANGED);
        PowerRuleEditor editor = new PowerRuleEditor(context, initial, adding, onSave);
        context.uiSettings().applyInterface(editor.body);
        editor.dialog.show();
    }

    static String summary(Context context, PowerRules.Rule rule) {
        String condition = rule.comparison == PowerRules.ANY ? "" :
                context.getString(R.string.rule_level_summary, OPERATORS[rule.comparison], rule.percent);
        if (rule.supply != PowerRules.ANY) {
            String state = context.getString(SUPPLIES[rule.supply]);
            condition = condition.isEmpty() ? state : context.getString(R.string.rule_pair, condition, state);
        }
        String effect = rule.power == PowerRules.UNCHANGED ? "" :
                context.getString(rule.power == 0 ? R.string.rule_system_profile : PROFILES[rule.power + 1]);
        if (rule.theme != PowerRules.UNCHANGED) {
            String mode = context.getString(rule.theme == 0 ? R.string.rule_system_theme : THEMES[rule.theme + 1]);
            effect = effect.isEmpty() ? mode : context.getString(R.string.rule_pair, effect, mode);
        }
        return context.getString(R.string.rule_summary, condition, effect);
    }

    private PowerRuleEditor(Context owner, PowerRules.Rule initial, boolean adding,
                            Consumer<PowerRules.Rule> onSave) {
        MaterialAlertDialogBuilder builder = new MaterialAlertDialogBuilder(owner);
        context = builder.getContext();
        enabled = initial.enabled;
        comparison = initial.comparison;
        supply = initial.supply;
        power = initial.power;
        theme = initial.theme;

        ScrollView scroll = new ScrollView(context);
        body = new LinearLayout(context);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(24), 0, dp(24), dp(8));
        body.setFocusableInTouchMode(true);
        scroll.addView(body);
        TextInputLayout title = outline(R.string.rule_name, false);
        name = input(title, InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        name.setFilters(new InputFilter[]{new InputFilter.LengthFilter(PowerRules.MAX_NAME_LENGTH)});
        name.setText(initial.name);
        row(title, 10);

        section(R.string.rule_when);
        choice(R.string.rule_level, COMPARISONS, comparison, value -> comparison = value);
        threshold = new LinearLayout(context);
        threshold.setGravity(Gravity.CENTER_VERTICAL);
        slider = new Slider(context);
        slider.setContentDescription(context.getString(R.string.rule_level));
        slider.setValueTo(100);
        slider.setStepSize(1);
        slider.setTickVisible(false);
        slider.setLabelFormatter(value -> context.getString(R.string.rule_percent, Math.round(value)));
        slider.setValue(initial.percent);
        threshold.addView(slider, new LinearLayout.LayoutParams(0, dp(56), 1f));
        TextInputLayout number = outline(R.string.rule_threshold, false);
        number.setSuffixText("%");
        percent = input(number, InputType.TYPE_CLASS_NUMBER);
        percent.setSelectAllOnFocus(true);
        percent.setText(context.getString(R.string.rule_number, initial.percent));
        int width = Math.max(dp(96), Math.round(percent.getPaint().measureText("100%")) + dp(44));
        threshold.addView(number, new LinearLayout.LayoutParams(width, LinearLayout.LayoutParams.WRAP_CONTENT));
        row(threshold, 8);
        choice(R.string.rule_supply, SUPPLIES, supply, value -> supply = value);

        section(R.string.rule_apply);
        choice(R.string.rule_profile, PROFILES, power + 1, value -> power = value - 1);
        choice(R.string.rule_theme, THEMES, theme + 1, value -> theme = value - 1);
        preview = new TextView(context);
        preview.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium);
        preview.setPadding(dp(16), dp(12), dp(16), dp(12));
        preview.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        row(preview, 16);

        dialog = builder.setTitle(adding ? R.string.rule_add : R.string.rule_edit)
                .setView(scroll)
                .setPositiveButton(R.string.rule_save, null)
                .setNegativeButton(android.R.string.cancel, null)
                .create();
        dialog.setOnShowListener(ignored -> {
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
                PowerRules.Rule result = draft();
                if (result == null) return;
                dialog.dismiss();
                onSave.accept(result);
            });
            refresh();
        });
        slider.addOnChangeListener((view, value, user) -> {
            if (user) percent.setText(context.getString(R.string.rule_number, Math.round(value)));
        });
        percent.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence text, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence text, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable text) {
                int value = level();
                if (value >= 0 && value <= 100) slider.setValue(value);
                refresh();
            }
        });
    }

    private int level() {
        if (comparison == PowerRules.ANY) return Math.round(slider.getValue());
        try {
            return Integer.parseInt(percent.getText().toString());
        } catch (NumberFormatException invalid) {
            return -1;
        }
    }

    private PowerRules.Rule draft() {
        int value = level();
        if (!PowerRules.validRule(comparison, value, supply, power, theme)) return null;
        return new PowerRules.Rule(name.getText().toString().trim(), enabled, comparison, value, supply, power, theme);
    }

    private void refresh() {
        threshold.setVisibility(comparison == PowerRules.ANY ? View.GONE : View.VISIBLE);
        PowerRules.Rule result = draft();
        boolean valid = result != null;
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(valid);
        if (valid) preview.setText(summary(context, result));
        else if (level() < 0 || level() > 100) preview.setText(R.string.rule_invalid_level);
        else if (comparison == PowerRules.ANY && supply == PowerRules.ANY) preview.setText(R.string.rule_missing_condition);
        else if (power == PowerRules.UNCHANGED && theme == PowerRules.UNCHANGED) preview.setText(R.string.rule_missing_action);
        else preview.setText(R.string.rule_impossible_level);
        GradientDrawable background = new GradientDrawable();
        background.setCornerRadius(dp(16));
        background.setColor(MaterialColors.getColor(preview, valid
                ? com.google.android.material.R.attr.colorPrimaryContainer
                : com.google.android.material.R.attr.colorErrorContainer));
        preview.setBackground(background);
        preview.setTextColor(MaterialColors.getColor(preview, valid
                ? com.google.android.material.R.attr.colorOnPrimaryContainer
                : com.google.android.material.R.attr.colorOnErrorContainer));
    }

    private void choice(int label, int[] entries, int selected, IntConsumer onSelection) {
        TextInputLayout layout = outline(label, true);
        MaterialAutoCompleteTextView menu = new MaterialAutoCompleteTextView(layout.getContext());
        menu.setInputType(InputType.TYPE_NULL);
        menu.setSingleLine(false);
        String[] items = new String[entries.length];
        for (int i = 0; i < entries.length; i++) items[i] = context.getString(entries[i]);
        menu.setSimpleItems(items);
        menu.setText(items[selected], false);
        menu.setOnItemClickListener((parent, view, position, id) -> {
            onSelection.accept(position);
            refresh();
        });
        layout.addView(menu);
        row(layout, 10);
    }

    private TextInputEditText input(TextInputLayout layout, int type) {
        TextInputEditText view = new TextInputEditText(layout.getContext());
        view.setSingleLine(true);
        view.setInputType(type);
        view.setImeOptions(EditorInfo.IME_ACTION_DONE);
        layout.addView(view);
        return view;
    }

    private TextInputLayout outline(int label, boolean dropdown) {
        TextInputLayout layout = new TextInputLayout(context, null, dropdown
                ? com.google.android.material.R.attr.textInputOutlinedExposedDropdownMenuStyle
                : com.google.android.material.R.attr.textInputOutlinedStyle);
        layout.setBoxCornerRadii(dp(14), dp(14), dp(14), dp(14));
        layout.setHint(label);
        return layout;
    }

    private void section(int label) {
        TextView heading = new TextView(context);
        heading.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_TitleSmall);
        heading.setTextColor(MaterialColors.getColor(heading, androidx.appcompat.R.attr.colorPrimary));
        heading.setText(label);
        ViewCompat.setAccessibilityHeading(heading, true);
        row(heading, 16);
    }

    private void row(View view, int margin) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(margin);
        body.addView(view, params);
    }

    private int dp(int value) {
        return Math.round(context.getResources().getDisplayMetrics().density * value);
    }
}
