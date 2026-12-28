package com.ccs.mint.ui;

import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.os.BatteryManager;
import android.os.PowerManager;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import com.ccs.mint.R;

import java.util.List;
import java.util.Map;

/** A snapshot of the user's choices and any temporary battery override. */
public final class UiSettings {
    static final String THEME = "theme", ACCENT = "accent", FONT = "font", SCALE = "scale",
            CODE_FONT = "codeFont", CODE_SIZE = "codeSize", BOLD = "bold", SPACING = "spacing",
            WRAP = "wrap", COMPACT = "compact", COLORS = "colors", MOTION = "reduceMotion",
            POWER = "power", AWAKE = "awake", BRIGHTNESS = "saverBrightness",
            RULES = "rules", AUTOMATIC = "automatic";
    static final int SYSTEM = 0, LIGHT = 1, DARK = 2, OLED = 3;
    static final int BALANCED = 1, SAVER = 2, PERFORMANCE = 3;
    private static final String[] UI_FONTS = {null, "sans-serif", "sans-serif-condensed", "serif", "monospace"};
    private static final String[] CODE_FONTS = {"monospace", "sans-serif", "sans-serif-condensed", "serif"};
    private final Map<String, ?> values;
    final PowerRules.State battery;
    final List<PowerRules.Rule> rules;
    final PowerRules.Rule active;
    final int theme, power;
    final String language;

    static SharedPreferences preferences(Context context) {
        return context.getSharedPreferences("mint_display", Context.MODE_PRIVATE);
    }

    static UiSettings load(Context context) {
        Intent intent = context.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        PowerManager power = context.getSystemService(PowerManager.class);
        return new UiSettings(preferences(context).getAll(), MintActivity.language(context),
                battery(intent, power != null && power.isPowerSaveMode()));
    }

    static PowerRules.State battery(Intent intent, boolean saver) {
        if (intent == null) return new PowerRules.State(-1, false, false, saver);
        int level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
        int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 0);
        // Only a full battery may match "exactly 100%".
        int percent = scale > 0 && level >= 0 && level <= scale ? (int) (100L * level / scale) : -1;
        boolean charging = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1) == BatteryManager.BATTERY_STATUS_CHARGING;
        return new PowerRules.State(percent, intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0, charging, saver);
    }

    UiSettings(Map<String, ?> values, String language, PowerRules.State battery) {
        this.values = values;
        this.language = language;
        this.battery = battery;
        Object saved = values.get(RULES);
        rules = PowerRules.decode(saved instanceof String ? (String) saved : "[]");
        active = enabled(AUTOMATIC) ? PowerRules.active(rules, battery) : null;
        theme = effectiveTheme(active);
        power = effectivePower(active, battery);
    }

    int effectiveTheme(PowerRules.Rule rule) {
        return rule != null && rule.theme >= 0 ? rule.theme : number(THEME);
    }

    boolean samePreferences(UiSettings other) {
        return values.equals(other.values) && language.equals(other.language);
    }

    boolean rulesStillCurrent(Context context) {
        return java.util.Objects.equals(values.get(RULES), preferences(context).getAll().get(RULES));
    }

    int effectivePower(PowerRules.Rule rule, PowerRules.State state) {
        int chosen = rule != null && rule.power >= 0 ? rule.power : number(POWER);
        if (chosen != SYSTEM) return chosen;
        return state.systemSaver ? SAVER : BALANCED;
    }

    boolean enabled(String key) {
        Object saved = values.get(key);
        return saved instanceof Boolean ? (Boolean) saved : key.equals(COLORS) || key.equals(AUTOMATIC);
    }

    int number(String key) {
        switch (key) {
            case SCALE: return bounded(key, 100, 85, 140);
            case CODE_SIZE: return bounded(key, 12, 10, 22);
            case SPACING: return bounded(key, 100, 100, 160);
            case FONT: return bounded(key, 0, 0, UI_FONTS.length - 1);
            case CODE_FONT: return bounded(key, 0, 0, CODE_FONTS.length - 1);
            case ACCENT: return bounded(key, 0, 0, 4);
            case AWAKE: return bounded(key, 0, 0, 2);
            case BRIGHTNESS: return bounded(key, 0, 0, 80);
            default: return bounded(key, 0, 0, 3);
        }
    }

    private int bounded(String key, int fallback, int min, int max) {
        Object value = values.get(key);
        if (!(value instanceof Integer)) return fallback;
        int n = (Integer) value;
        return n >= min && n <= max ? n : fallback;
    }

    boolean appearanceChanged(UiSettings other) {
        return theme != other.theme || !language.equals(other.language) || number(ACCENT) != other.number(ACCENT)
                || number(FONT) != other.number(FONT) || number(SCALE) != other.number(SCALE);
    }

    boolean codeChanged(UiSettings other) {
        for (String key : new String[]{CODE_FONT, CODE_SIZE, SPACING})
            if (number(key) != other.number(key)) return true;
        return wrapLines() != other.wrapLines() || compactRows() != other.compactRows()
                || syntaxColors() != other.syntaxColors() || enabled(BOLD) != other.enabled(BOLD);
    }

    void applyInterface(View view) {
        if (number(FONT) == 0) return;
        if (view instanceof TextView && view.getId() != R.id.text && view.getId() != R.id.line) {
            TextView label = (TextView) view;
            Typeface prior = label.getTypeface();
            if (!Typeface.MONOSPACE.equals(prior)) {
                label.setTypeface(Typeface.create(UI_FONTS[number(FONT)],
                        prior == null ? Typeface.NORMAL : prior.getStyle()));
            }
        } else if (view instanceof ViewGroup) {
            ViewGroup parent = (ViewGroup) view;
            for (int i = 0; i < parent.getChildCount(); i++) applyInterface(parent.getChildAt(i));
        }
    }

    public Typeface codeTypeface() {
        return Typeface.create(CODE_FONTS[number(CODE_FONT)], enabled(BOLD) ? Typeface.BOLD : Typeface.NORMAL);
    }

    public void applyCode(TextView view) {
        view.setTypeface(codeTypeface());
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, codeSize());
        view.setLineSpacing(0, lineSpacing());
    }

    public int codeSize() { return number(CODE_SIZE); }
    public float lineSpacing() { return number(SPACING) / 100f; }
    public boolean wrapLines() { return enabled(WRAP); }
    public boolean compactRows() { return enabled(COMPACT); }
    public boolean syntaxColors() { return enabled(COLORS); }
    public boolean reduceMotion() { return enabled(MOTION) || saver(); }
    public boolean saver() { return power == SAVER; }
    public int progressIntervalMs() { return saver() ? 800 : power == PERFORMANCE ? 80 : 120; }

    boolean stayAwake() {
        int awake = number(AWAKE);
        return !saver() && (awake == 2 || (awake == 1 && battery.plugged));
    }
}
