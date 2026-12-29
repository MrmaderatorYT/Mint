package com.ccs.mint.ui;

import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MenuItem;
import android.view.View;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.widget.PopupMenu;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.widget.NestedScrollView;

import com.ccs.mint.R;
import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.radiobutton.MaterialRadioButton;
import com.google.android.material.slider.LabelFormatter;
import com.google.android.material.slider.Slider;
import com.google.android.material.tabs.TabLayout;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.IntConsumer;

import static android.view.ViewGroup.LayoutParams.MATCH_PARENT;
import static android.view.ViewGroup.LayoutParams.WRAP_CONTENT;
import static com.google.android.material.R.attr.colorOnSurface;
import static com.google.android.material.R.attr.colorOnSurfaceVariant;
import static com.google.android.material.R.attr.colorSurfaceContainer;
import static com.google.android.material.R.attr.colorSurfaceContainerHigh;

public final class SettingsActivity extends MintActivity {
    private static final int[] TABS = {R.string.settings_appearance, R.string.settings_code,
            R.string.settings_power, R.string.settings_rules};
    private static final int[] THEMES = {R.string.settings_theme_system, R.string.settings_theme_light,
            R.string.settings_theme_dark, R.string.settings_theme_oled};
    private static final int[] ACCENTS = {R.string.settings_mint, R.string.settings_ocean,
            R.string.settings_iris, R.string.settings_honey, R.string.settings_rose};
    private static final int[] SWATCHES = {0xff24ac72, 0xff278fdb, 0xff9073d7, 0xffe49b30, 0xffd85d87};
    private static final int[] PROFILES = {R.string.settings_power_system, R.string.settings_power_balanced,
            R.string.settings_power_saver, R.string.settings_power_performance};
    private static final int[] DESCRIPTIONS = {R.string.settings_system_help, R.string.settings_balanced_help,
            R.string.settings_saver_help, R.string.settings_performance_help};
    private static final String SAMPLE = "uint32_t sum(uint32_t a, uint32_t b) {\n    return a + b;\n}";

    private NestedScrollView scroll;
    private LinearLayout body;
    private TextView preview, battery, effective, matching;
    private LinearProgressIndicator gauge;
    private int page, primary, ink, muted;
    private UiSettings displayed;
    private final List<TextView> ruleLabels = new ArrayList<>();

    @Override protected void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        setContentView(R.layout.activity_settings);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.settings_root), (view, insets) -> {
            Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.displayCutout());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsetsCompat.CONSUMED;
        });
        MaterialToolbar toolbar = findViewById(R.id.settings_toolbar);
        toolbar.setNavigationOnClickListener(v -> finish());
        toolbar.getMenu().add(R.string.settings_reset).setOnMenuItemClickListener(item -> {
            confirmReset();
            return true;
        }).setShowAsAction(MenuItem.SHOW_AS_ACTION_IF_ROOM);
        scroll = findViewById(R.id.settings_scroll);
        body = findViewById(R.id.settings_body);
        primary = color(androidx.appcompat.R.attr.colorPrimary);
        ink = color(colorOnSurface);
        muted = color(colorOnSurfaceVariant);
        if (savedState != null) page = savedState.getInt("page");
        TabLayout tabs = findViewById(R.id.settings_tabs);
        for (int i = 0; i < TABS.length; i++) tabs.addTab(tabs.newTab().setText(TABS[i]), i == page);
        tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override public void onTabSelected(TabLayout.Tab tab) {
                page = tab.getPosition();
                render(0);
            }
            @Override public void onTabUnselected(TabLayout.Tab tab) {}
            @Override public void onTabReselected(TabLayout.Tab tab) { scroll.scrollTo(0, 0); }
        });
        uiSettings().applyInterface(tabs);
        render(savedState == null ? 0 : savedState.getInt("y"));
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putInt("page", page);
        state.putInt("y", scroll.getScrollY());
        super.onSaveInstanceState(state);
    }

    private void render(int y) {
        displayed = uiSettings();
        body.removeAllViews();
        preview = battery = null;
        ruleLabels.clear();
        switch (page) {
            case 0 -> appearance();
            case 1 -> code();
            case 2 -> power();
            case 3 -> rules();
        }
        uiSettings().applyInterface(body);
        if (preview != null) uiSettings().applyCode(preview);
        updateStatus();
        scroll.post(() -> scroll.scrollTo(0, y));
    }

    private void save(SharedPreferences.Editor edit) {
        edit.apply();
        refreshSettings();
        render(scroll.getScrollY());
    }

    private void confirmReset() {
        new MaterialAlertDialogBuilder(this).setTitle(R.string.settings_reset_confirm)
                .setMessage(R.string.settings_reset_detail)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.settings_reset, (dialog, which) ->
                        save(UiSettings.preferences(this).edit().clear())).show();
    }

    private void appearance() {
        heading(R.string.rule_theme);
        if (uiSettings().active != null && uiSettings().active.theme >= 0)
            note(getString(R.string.settings_active, activeName()));
        pickers(true);
        heading(R.string.settings_accent);
        pickers(false);
        heading(R.string.settings_ui);
        LinearLayout card = card();
        int[] languages = {R.string.mint_language_english, R.string.mint_language_ukrainian};
        int language = UKRAINIAN.equals(uiSettings().language) ? 1 : 0;
        action(card, getString(R.string.mint_language), getString(languages[language]),
                v -> choose(R.string.mint_language, languages, language, i -> chooseLanguage(i == 1 ? UKRAINIAN : ENGLISH)));
        select(card, UiSettings.FONT, R.string.settings_font, R.string.settings_theme_system,
                R.string.settings_sans, R.string.settings_condensed, R.string.settings_serif, R.string.settings_mono);
        range(card, UiSettings.SCALE, R.string.settings_scale, 85, 140, 5);
        toggle(card, UiSettings.MOTION, R.string.settings_motion, getString(R.string.settings_motion_help));
        heading(R.string.support_heading_settings);
        action(card(), getString(R.string.support_mint), getString(R.string.support_place), v -> openPatreon());
    }

    private void pickers(boolean theme) {
        String key = theme ? UiSettings.THEME : UiSettings.ACCENT;
        int[] names = theme ? THEMES : ACCENTS;
        int columns = theme && getResources().getConfiguration().screenWidthDp <
                340 * getResources().getConfiguration().fontScale ? 2 : names.length;
        LinearLayout row = null;
        for (int i = 0; i < names.length; i++) {
            if (i % columns == 0) {
                row = horizontal();
                body.addView(row);
            }
            int index = i;
            boolean selected = uiSettings().number(key) == i;
            LinearLayout button = vertical();
            button.setGravity(Gravity.CENTER);
            button.setPadding(dp(3), dp(3), dp(3), dp(3));
            button.setSelected(selected);
            button.setContentDescription(getString(names[i]));
            button.setTooltipText(getString(names[i]));
            clickable(button, v -> setNumber(key, index));
            button.addView(new SettingSwatch(this, theme ? i : -1, theme ? primary : SWATCHES[i], selected),
                    MATCH_PARENT, dp(theme ? 60 : 52));
            if (theme) {
                TextView title = label(getString(names[i]), 13, selected ? primary : muted);
                if (selected) title.setTypeface(null, Typeface.BOLD);
                title.setGravity(Gravity.CENTER);
                button.addView(title);
            }
            row.addView(button, weight());
        }
    }

    private void code() {
        heading(R.string.settings_preview);
        LinearLayout sample = card();
        preview = label(new Highlighter(this, uiSettings().syntaxColors()).code(SAMPLE), 12, ink);
        preview.setPadding(dp(16), dp(12), dp(16), dp(12));
        if (uiSettings().wrapLines()) sample.addView(preview);
        else {
            HorizontalScrollView pan = new HorizontalScrollView(this);
            pan.addView(preview);
            sample.addView(pan);
        }
        heading(R.string.settings_typography);
        LinearLayout font = card();
        select(font, UiSettings.CODE_FONT, R.string.settings_code_font, R.string.settings_mono,
                R.string.settings_sans, R.string.settings_condensed, R.string.settings_serif);
        range(font, UiSettings.CODE_SIZE, R.string.settings_code_size, 10, 22, 1);
        range(font, UiSettings.SPACING, R.string.settings_spacing, 100, 160, 5);
        toggle(font, UiSettings.BOLD, R.string.settings_bold, null);
        heading(R.string.settings_layout);
        LinearLayout layout = card();
        toggle(layout, UiSettings.COLORS, R.string.settings_colors, null);
        toggle(layout, UiSettings.WRAP, R.string.settings_wrap, null);
        toggle(layout, UiSettings.COMPACT, R.string.settings_compact, null);
    }

    private void power() {
        statusCard();
        heading(R.string.rule_profile);
        LinearLayout profiles = card();
        for (int i = 0; i < PROFILES.length; i++) {
            int value = i;
            boolean checked = uiSettings().number(UiSettings.POWER) == i;
            LinearLayout row = row(profiles);
            row.addView(labels(getString(PROFILES[i]), getString(DESCRIPTIONS[i])), weight());
            MaterialRadioButton mark = new MaterialRadioButton(this);
            mark.setChecked(checked);
            mark.setClickable(false);
            mark.setFocusable(false);
            mark.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            row.addView(mark, WRAP_CONTENT, WRAP_CONTENT);
            row.setSelected(checked);
            clickable(row, v -> setNumber(UiSettings.POWER, value));
        }
        heading(R.string.settings_screen);
        LinearLayout screen = card();
        select(screen, UiSettings.AWAKE, R.string.settings_awake, R.string.settings_off,
                R.string.settings_plugged, R.string.settings_always);
        range(screen, UiSettings.BRIGHTNESS, R.string.settings_brightness, 0, 80, 10);
        note(getString(R.string.settings_local));
    }

    private void statusCard() {
        LinearLayout status = card();
        status.setBackground(rounded(color(colorSurfaceContainerHigh)));
        status.setPadding(dp(18), dp(16), dp(18), dp(16));
        battery = label("", 20, ink);
        battery.setTypeface(null, Typeface.BOLD);
        status.addView(battery);
        gauge = new LinearProgressIndicator(this);
        gauge.setTrackThickness(dp(6));
        gauge.setTrackCornerRadius(dp(3));
        gauge.setIndeterminate(false);
        gauge.setIndicatorColor(primary);
        LinearLayout.LayoutParams bar = new LinearLayout.LayoutParams(MATCH_PARENT, dp(6));
        bar.setMargins(0, dp(12), 0, dp(12));
        status.addView(gauge, bar);
        effective = label("", 16, primary);
        matching = label("", 14, muted);
        matching.setPadding(0, dp(4), 0, 0);
        status.addView(effective);
        status.addView(matching);
    }

    private String ruleName(int i) {
        String name = uiSettings().rules.get(i).name;
        return name.isEmpty() ? getString(R.string.settings_number, i + 1) : name;
    }

    private String activeName() {
        return ruleName(uiSettings().rules.indexOf(uiSettings().active));
    }

    @Override protected void onBatteryChanged() {
        updateStatus();
    }

    @Override protected void onStart() {
        super.onStart();
        updateStatus();
    }

    private void updateStatus() {
        UiSettings settings = uiSettings();
        if (!settings.samePreferences(displayed) || (page == 0 &&
                displayed.rules.indexOf(displayed.active) != settings.rules.indexOf(settings.active))) {
            render(scroll.getScrollY());
            return;
        }
        if (battery == null) return;
        PowerRules.State state = settings.battery;
        int supply = state.charging ? R.string.rule_charging :
                state.plugged ? R.string.rule_plugged : R.string.rule_unplugged;
        battery.setText(state.percent < 0 ? getString(R.string.settings_unknown) :
                getString(R.string.settings_current, getString(R.string.rule_percent, state.percent), getString(supply)));
        gauge.setProgress(Math.max(state.percent, 0));
        effective.setText(getString(R.string.settings_current,
                getString(PROFILES[settings.power]), getString(THEMES[settings.theme])));
        matching.setText(settings.active == null ? getString(R.string.settings_base) :
                getString(R.string.settings_active, activeName()));
        for (int i = 0; i < ruleLabels.size(); i++) {
            boolean active = settings.rules.get(i) == settings.active;
            TextView label = ruleLabels.get(i);
            label.setText(active ? getString(R.string.settings_current, ruleName(i),
                    getString(R.string.settings_active_label)) : ruleName(i));
            label.setTextColor(active ? primary : ink);
        }
    }

    private void rules() {
        statusCard();
        LinearLayout controls = card();
        toggle(controls, UiSettings.AUTOMATIC, R.string.settings_automatic, getString(R.string.settings_priority));
        action(controls, getString(R.string.simulator_title), null, v -> PowerRuleSimulator.show(this, uiSettings()));
        List<PowerRules.Rule> list = uiSettings().rules;
        if (!list.isEmpty()) {
            heading(R.string.settings_order);
            LinearLayout rows = card();
            for (int i = 0; i < list.size(); i++) ruleRow(rows, i, list.get(i));
        }
        if (list.size() == PowerRules.MAX_RULES) {
            note(getString(R.string.settings_limit, PowerRules.MAX_RULES));
            return;
        }
        MaterialButton add = new MaterialButton(this);
        add.setText(R.string.rule_add);
        add.setOnClickListener(v -> editRule(-1, null));
        LinearLayout.LayoutParams button = new LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT);
        button.topMargin = dp(12);
        body.addView(add, button);
        heading(R.string.settings_templates);
        LinearLayout templates = card();
        template(templates, R.string.settings_full, PowerRules.EQ, 100, UiSettings.PERFORMANCE);
        template(templates, R.string.settings_high, PowerRules.GT, 50, UiSettings.BALANCED);
        template(templates, R.string.settings_low, PowerRules.LE, 20, UiSettings.SAVER);
    }

    private void template(LinearLayout card, int name, int op, int percent, int profile) {
        PowerRules.Rule rule = new PowerRules.Rule(getString(name), true, op, percent, PowerRules.ANY,
                profile, PowerRules.UNCHANGED);
        action(card, rule.name, PowerRuleEditor.summary(this, rule), v -> editRule(-1, rule));
    }

    private void ruleRow(LinearLayout card, int i, PowerRules.Rule rule) {
        LinearLayout row = row(card);
        row.setPaddingRelative(dp(16), dp(4), 0, dp(4));
        LinearLayout details = labels(ruleName(i), PowerRuleEditor.summary(this, rule));
        ruleLabels.add((TextView) details.getChildAt(0));
        clickable(details, v -> editRule(i, rule));
        row.addView(details, weight());
        MaterialSwitch toggle = new MaterialSwitch(this);
        toggle.setContentDescription(ruleName(i));
        toggle.setChecked(rule.enabled);
        toggle.setOnCheckedChangeListener((v, enabled) -> {
            List<PowerRules.Rule> list = new ArrayList<>(uiSettings().rules);
            list.set(i, new PowerRules.Rule(rule.name, enabled, rule.comparison, rule.percent,
                    rule.supply, rule.power, rule.theme));
            saveRules(displayed, list);
        });
        row.addView(toggle, WRAP_CONTENT, dp(48));
        ImageButton more = new ImageButton(this, null, android.R.attr.actionButtonStyle);
        more.setImageResource(R.drawable.ic_settings_more);
        more.setColorFilter(muted);
        more.setContentDescription(getString(R.string.settings_more, ruleName(i)));
        more.setOnClickListener(v -> ruleMenu(v, i));
        row.addView(more, dp(48), dp(48));
    }

    private void editRule(int i, PowerRules.Rule initial) {
        UiSettings source = displayed;
        PowerRuleEditor.show(this, initial, i < 0, rule -> {
            List<PowerRules.Rule> list = new ArrayList<>(source.rules);
            if (i >= 0) list.set(i, rule);
            else list.add(rule);
            saveRules(source, list);
        });
    }

    private void ruleMenu(View anchor, int i) {
        UiSettings source = displayed;
        List<PowerRules.Rule> list = new ArrayList<>(source.rules);
        PopupMenu menu = new PopupMenu(this, anchor);
        menu.getMenu().add(R.string.rule_edit).setOnMenuItemClickListener(item -> {
            if (canEdit(source)) editRule(i, list.get(i));
            return true;
        });
        for (int delta : new int[]{-1, 1}) {
            if (i + delta < 0 || i + delta >= list.size()) continue;
            menu.getMenu().add(delta < 0 ? R.string.settings_up : R.string.settings_down)
                    .setOnMenuItemClickListener(item -> {
                        Collections.swap(list, i, i + delta);
                        saveRules(source, list);
                        return true;
                    });
        }
        menu.getMenu().add(R.string.settings_delete).setOnMenuItemClickListener(item -> {
            new MaterialAlertDialogBuilder(this).setTitle(getString(R.string.settings_remove, ruleName(i)))
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.settings_delete, (dialog, ignored) -> {
                        list.remove(i);
                        saveRules(source, list);
                    }).show();
            return true;
        });
        menu.show();
    }

    private boolean canEdit(UiSettings source) {
        if (source.rulesStillCurrent(this)) return true;
        Toast.makeText(this, R.string.settings_rules_changed, Toast.LENGTH_LONG).show();
        refreshSettings();
        render(scroll.getScrollY());
        return false;
    }

    private void saveRules(UiSettings source, List<PowerRules.Rule> rules) {
        if (canEdit(source))
            save(UiSettings.preferences(this).edit().putString(UiSettings.RULES, PowerRules.encode(rules)));
    }

    private void setNumber(String key, int n) {
        if (uiSettings().number(key) != n)
            save(UiSettings.preferences(this).edit().putInt(key, n));
    }

    private void select(LinearLayout card, String key, int title, int... options) {
        int index = uiSettings().number(key);
        action(card, getString(title), getString(options[index]),
                v -> choose(title, options, index, i -> setNumber(key, i)));
    }

    private void choose(int title, int[] options, int index, IntConsumer listener) {
        String[] values = new String[options.length];
        for (int i = 0; i < options.length; i++) values[i] = getString(options[i]);
        new MaterialAlertDialogBuilder(this).setTitle(title)
                .setSingleChoiceItems(values, index, (dialog, i) -> {
                    dialog.dismiss();
                    listener.accept(i);
                }).setNegativeButton(android.R.string.cancel, null).show();
    }

    private void toggle(LinearLayout card, String key, int title, String help) {
        LinearLayout row = row(card);
        row.addView(labels(getString(title), help), weight());
        MaterialSwitch button = new MaterialSwitch(this);
        button.setChecked(uiSettings().enabled(key));
        button.setContentDescription(getString(title));
        button.setOnCheckedChangeListener((v, value) -> save(UiSettings.preferences(this).edit().putBoolean(key, value)));
        row.addView(button, WRAP_CONTENT, dp(48));
        clickable(row, v -> button.toggle());
    }

    private String displayValue(String key, int n) {
        if (UiSettings.BRIGHTNESS.equals(key) && n == 0) return getString(R.string.settings_theme_system);
        return getString(UiSettings.CODE_SIZE.equals(key) ? R.string.settings_sp : R.string.rule_percent, n);
    }

    private void range(LinearLayout card, String key, int title, int min, int max, int step) {
        LinearLayout box = vertical();
        box.setPadding(dp(16), dp(12), dp(16), 0);
        LinearLayout row = horizontal();
        row.addView(label(getString(title), 16, ink), weight());
        int value = uiSettings().number(key);
        TextView amount = label(displayValue(key, value), 14, primary);
        amount.setPaddingRelative(dp(8), 0, 0, 0);
        row.addView(amount);
        box.addView(row);
        Slider slider = new Slider(this);
        slider.setValueFrom(min);
        slider.setValueTo(max);
        slider.setStepSize(step);
        slider.setValue(min + Math.round((value - min) / (float) step) * step);
        slider.setLabelBehavior(LabelFormatter.LABEL_GONE);
        slider.setContentDescription(getString(title));
        // Keep the slider attached during a drag. Keyboard and accessibility changes have no touch-stop event.
        class SliderEvents implements Slider.OnSliderTouchListener, Slider.OnChangeListener {
            boolean dragging;
            @Override public void onStartTrackingTouch(Slider view) { dragging = true; }
            @Override public void onStopTrackingTouch(Slider view) {
                dragging = false;
                setNumber(key, Math.round(view.getValue()));
            }
            @Override public void onValueChange(Slider view, float position, boolean fromUser) {
                int n = Math.round(position);
                amount.setText(displayValue(key, n));
                if (preview != null && UiSettings.CODE_SIZE.equals(key)) preview.setTextSize(n);
                if (preview != null && UiSettings.SPACING.equals(key)) preview.setLineSpacing(0, n / 100f);
                if (fromUser && !dragging) setNumber(key, n);
            }
        }
        SliderEvents events = new SliderEvents();
        slider.addOnChangeListener(events);
        slider.addOnSliderTouchListener(events);
        box.addView(slider);
        card.addView(box);
    }

    private void action(LinearLayout card, String title, String detail, View.OnClickListener onClick) {
        LinearLayout row = row(card);
        row.addView(labels(title, detail), weight());
        TextView arrow = label("›", 26, muted);
        arrow.setPaddingRelative(dp(12), 0, dp(4), 0);
        arrow.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        row.addView(arrow);
        clickable(row, onClick);
    }

    private void clickable(View view, View.OnClickListener listener) {
        TypedValue ripple = new TypedValue();
        getTheme().resolveAttribute(android.R.attr.selectableItemBackground, ripple, true);
        view.setBackgroundResource(ripple.resourceId);
        view.setFocusable(true);
        view.setOnClickListener(listener);
    }

    private LinearLayout labels(String title, String detail) {
        LinearLayout labels = vertical();
        labels.setPaddingRelative(0, dp(9), dp(8), dp(9));
        labels.addView(label(title, 16, ink));
        if (detail != null) {
            TextView sub = label(detail, 14, muted);
            sub.setPadding(0, dp(3), 0, 0);
            labels.addView(sub);
        }
        return labels;
    }

    private LinearLayout card() {
        LinearLayout card = vertical();
        card.setBackground(rounded(color(colorSurfaceContainer)));
        card.setPadding(0, dp(4), 0, dp(4));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT);
        params.topMargin = dp(8);
        body.addView(card, params);
        return card;
    }

    private GradientDrawable rounded(int fill) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(fill);
        shape.setCornerRadius(dp(20));
        return shape;
    }

    private LinearLayout row(LinearLayout parent) {
        LinearLayout row = horizontal();
        row.setMinimumHeight(dp(56));
        row.setPadding(dp(16), dp(2), dp(16), dp(2));
        parent.addView(row, MATCH_PARENT, WRAP_CONTENT);
        return row;
    }

    private void heading(int title) {
        TextView label = label(getString(title), 14, primary);
        label.setTypeface(null, Typeface.BOLD);
        label.setPadding(dp(8), dp(16), dp(8), dp(4));
        ViewCompat.setAccessibilityHeading(label, true);
        body.addView(label);
    }

    private void note(String text) {
        TextView label = label(text, 14, muted);
        label.setPadding(dp(8), dp(10), dp(8), dp(8));
        body.addView(label);
    }

    private TextView label(CharSequence text, int size, int color) {
        TextView label = new TextView(this);
        label.setText(text);
        label.setTextColor(color);
        label.setTextSize(size);
        return label;
    }

    private LinearLayout vertical() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        return box;
    }

    private LinearLayout horizontal() {
        LinearLayout box = new LinearLayout(this);
        box.setGravity(Gravity.CENTER_VERTICAL);
        return box;
    }

    private LinearLayout.LayoutParams weight() { return new LinearLayout.LayoutParams(0, WRAP_CONTENT, 1); }
    private int color(int attr) { return MaterialColors.getColor(body, attr); }
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }
}
