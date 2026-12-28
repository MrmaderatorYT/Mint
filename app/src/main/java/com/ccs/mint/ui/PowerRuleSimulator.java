package com.ccs.mint.ui;

import android.content.Context;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.ccs.mint.R;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.slider.Slider;

/** Previews the saved rules against a local, hypothetical battery state. */
final class PowerRuleSimulator {
    private static final int[] PROFILES = {
            R.string.settings_power_system, R.string.settings_power_balanced,
            R.string.settings_power_saver, R.string.settings_power_performance
    };
    private static final int[] THEMES = {
            R.string.settings_theme_system, R.string.settings_theme_light,
            R.string.settings_theme_dark, R.string.settings_theme_oled
    };

    private final Context context;
    private final UiSettings settings;
    private final Slider level;
    private final MaterialButton minus, plus;
    private final MaterialSwitch plugged, charging, saver;
    private final TextView percent, match, effects;
    private PowerRules.Rule shownRule;
    private int shownPower = -1, shownTheme = -1;

    static void show(Context context, UiSettings settings) {
        MaterialAlertDialogBuilder dialog = new MaterialAlertDialogBuilder(context);
        PowerRuleSimulator simulator = new PowerRuleSimulator(dialog.getContext(), settings);
        dialog.setTitle(R.string.simulator_title).setView(simulator.content())
                .setPositiveButton(R.string.ws_close, null).show();
    }

    private PowerRuleSimulator(Context context, UiSettings settings) {
        this.context = context;
        this.settings = settings;
        PowerRules.State initial = settings.battery;
        level = new Slider(context);
        level.setContentDescription(context.getString(R.string.rule_level));
        level.setValueTo(100);
        level.setStepSize(1);
        level.setTickVisible(false);
        level.setLabelFormatter(value -> context.getString(R.string.rule_percent, Math.round(value)));
        level.setValue(initial.percent < 0 ? 50 : initial.percent);
        minus = step(-1, R.string.simulator_decrease);
        plus = step(1, R.string.simulator_increase);
        percent = label(com.google.android.material.R.style.TextAppearance_Material3_HeadlineMedium);
        percent.setGravity(Gravity.CENTER);
        percent.setTextColor(MaterialColors.getColor(percent, androidx.appcompat.R.attr.colorPrimary));
        plugged = toggle(R.string.rule_plugged, initial.plugged);
        charging = toggle(R.string.rule_charging, initial.charging);
        saver = toggle(R.string.simulator_saver, initial.systemSaver);
        match = label(com.google.android.material.R.style.TextAppearance_Material3_TitleMedium);
        effects = label(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium);
        level.addOnChangeListener((slider, value, user) -> refresh());
        plugged.setOnCheckedChangeListener((button, checked) -> {
            if (!checked && charging.isChecked()) charging.setChecked(false);
            else refresh();
        });
        charging.setOnCheckedChangeListener((button, checked) -> {
            if (checked && !plugged.isChecked()) plugged.setChecked(true);
            else refresh();
        });
        saver.setOnCheckedChangeListener((button, checked) -> refresh());
        refresh();
    }

    private View content() {
        ScrollView scroll = new ScrollView(context);
        LinearLayout body = new LinearLayout(context);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(24), dp(8), dp(24), dp(8));
        scroll.addView(body);
        TextView hint = label(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium);
        hint.setText(R.string.simulator_hint);
        hint.setPadding(0, 0, 0, dp(12));
        body.addView(hint);

        LinearLayout controls = new LinearLayout(context);
        controls.setGravity(Gravity.CENTER_VERTICAL);
        controls.addView(minus, dp(56), dp(52));
        controls.addView(percent, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
        controls.addView(plus, dp(56), dp(52));
        body.addView(controls);
        body.addView(level);
        body.addView(plugged);
        body.addView(charging);
        body.addView(saver);

        LinearLayout result = new LinearLayout(context);
        result.setOrientation(LinearLayout.VERTICAL);
        result.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        result.setPadding(dp(16), dp(12), dp(16), dp(12));
        GradientDrawable background = new GradientDrawable();
        background.setCornerRadius(dp(16));
        background.setColor(MaterialColors.getColor(result, com.google.android.material.R.attr.colorPrimaryContainer));
        result.setBackground(background);
        int color = MaterialColors.getColor(result, com.google.android.material.R.attr.colorOnPrimaryContainer);
        match.setTextColor(color);
        effects.setTextColor(color);
        effects.setPadding(0, dp(6), 0, 0);
        result.addView(match);
        result.addView(effects);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(12);
        body.addView(result, params);
        settings.applyInterface(body);
        return scroll;
    }

    private void refresh() {
        int value = Math.round(level.getValue());
        minus.setEnabled(value > 0);
        plus.setEnabled(value < 100);
        percent.setText(context.getString(R.string.rule_percent, value));
        PowerRules.State state = new PowerRules.State(value, plugged.isChecked(), charging.isChecked(), saver.isChecked());
        boolean enabled = settings.enabled(UiSettings.AUTOMATIC);
        PowerRules.Rule rule = enabled ? PowerRules.active(settings.rules, state) : null;
        int power = settings.effectivePower(rule, state);
        int theme = settings.effectiveTheme(rule);
        // Avoid announcing the same result at every slider step.
        if (rule == shownRule && power == shownPower && theme == shownTheme) return;
        shownRule = rule;
        shownPower = power;
        shownTheme = theme;
        if (!enabled) match.setText(R.string.simulator_off);
        else if (rule == null) match.setText(R.string.simulator_none);
        else match.setText(rule.name.isEmpty() ? PowerRuleEditor.summary(context, rule) : rule.name);
        effects.setText(context.getString(R.string.simulator_effects,
                context.getString(PROFILES[power]), context.getString(THEMES[theme])));
    }

    private MaterialButton step(int delta, int description) {
        MaterialButton button = new MaterialButton(context, null,
                com.google.android.material.R.attr.materialButtonOutlinedStyle);
        button.setPadding(0, 0, 0, 0);
        button.setText(delta > 0 ? "+" : "−");
        button.setTextSize(22);
        button.setContentDescription(context.getString(description));
        button.setOnClickListener(view -> level.setValue(Math.max(0, Math.min(100, level.getValue() + delta))));
        return button;
    }

    private MaterialSwitch toggle(int label, boolean checked) {
        MaterialSwitch toggle = new MaterialSwitch(context);
        toggle.setText(label);
        toggle.setChecked(checked);
        toggle.setMinHeight(dp(52));
        toggle.setSwitchPadding(dp(12));
        return toggle;
    }

    private TextView label(int style) {
        TextView text = new TextView(context);
        text.setTextAppearance(style);
        return text;
    }

    private int dp(int value) {
        return Math.round(context.getResources().getDisplayMetrics().density * value);
    }
}
