package com.ccs.mint.ui;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.util.ArrayList;
import java.util.List;

/** Ordered overrides of Mint's own preferences. The first enabled match wins. */
final class PowerRules {
    static final int MAX_RULES = 32;
    static final int MAX_NAME_LENGTH = 80;
    // Even an entirely JSON-escaped name fits in this per-rule budget.
    private static final int MAX_JSON_LENGTH = MAX_RULES * 640;

    // Stored values are stable across locale changes.
    static final int ANY = 0, LT = 1, LE = 2, EQ = 3, GE = 4, GT = 5;
    static final int PLUGGED = 1, UNPLUGGED = 2, CHARGING = 3, ON_BATTERY_SAVER = 4;
    static final int UNCHANGED = -1;

    private PowerRules() {}

    static final class State {
        static final State UNKNOWN = new State(-1, false, false, false);
        final int percent;
        final boolean plugged, charging, systemSaver;

        State(int percent, boolean plugged, boolean charging, boolean systemSaver) {
            this.percent = percent >= 0 && percent <= 100 ? percent : -1;
            this.plugged = plugged || charging;
            this.charging = charging;
            this.systemSaver = systemSaver;
        }
    }

    static boolean validRule(int comparison, int percent, int supply, int power, int theme) {
        return comparison >= ANY && comparison <= GT && percent >= 0 && percent <= 100
                && supply >= ANY && supply <= ON_BATTERY_SAVER
                && (comparison != ANY || supply != ANY)
                && !(comparison == LT && percent == 0) && !(comparison == GT && percent == 100)
                && power >= UNCHANGED && power <= 3 && theme >= UNCHANGED && theme <= 3
                && (power != UNCHANGED || theme != UNCHANGED);
    }

    static final class Rule {
        final String name;
        final boolean enabled;
        final int comparison, percent, supply, power, theme;

        Rule(String name, boolean enabled, int comparison, int percent, int supply, int power, int theme) {
            if (name == null || name.length() > MAX_NAME_LENGTH
                    || !validRule(comparison, percent, supply, power, theme)) {
                throw new IllegalArgumentException("Invalid battery rule");
            }
            this.name = name;
            this.enabled = enabled;
            this.comparison = comparison;
            this.percent = percent;
            this.supply = supply;
            this.power = power;
            this.theme = theme;
        }

        boolean matches(State state) {
            if (!enabled || state == null) return false;
            // An unavailable level must never look like a low or empty battery.
            if (comparison != ANY && state.percent < 0) return false;
            if (supply == PLUGGED && !state.plugged) return false;
            if (supply == UNPLUGGED && (state.plugged || state.percent < 0)) return false;
            if (supply == CHARGING && !state.charging) return false;
            if (supply == ON_BATTERY_SAVER && !state.systemSaver) return false;
            switch (comparison) {
                case ANY: return true;
                case LT: return state.percent < percent;
                case LE: return state.percent <= percent;
                case EQ: return state.percent == percent;
                case GE: return state.percent >= percent;
                case GT: return state.percent > percent;
                default: return false;
            }
        }
    }

    static Rule active(List<Rule> rules, State state) {
        for (Rule rule : rules) if (rule.matches(state)) return rule;
        return null;
    }

    static String encode(List<Rule> rules) {
        if (rules.size() > MAX_RULES) throw new IllegalArgumentException("Too many battery rules");
        JSONArray array = new JSONArray();
        try {
            for (Rule rule : rules) {
                array.put(new JSONObject().put("name", rule.name).put("enabled", rule.enabled)
                        .put("comparison", rule.comparison).put("percent", rule.percent)
                        .put("supply", rule.supply).put("power", rule.power).put("theme", rule.theme));
            }
        } catch (JSONException impossible) {
            throw new IllegalStateException(impossible);
        }
        return array.toString();
    }

    static List<Rule> decode(String saved) {
        List<Rule> rules = new ArrayList<>();
        if (saved == null || saved.isEmpty() || saved.length() > MAX_JSON_LENGTH) return rules;
        try {
            JSONTokener input = new JSONTokener(saved);
            JSONArray array = new JSONArray(input);
            if (input.nextClean() != 0 || array.length() > MAX_RULES) return rules;
            for (int i = 0; i < array.length(); i++) {
                JSONObject item = array.getJSONObject(i);
                // getInt/getBoolean would silently coerce malformed strings or fractional thresholds.
                rules.add(new Rule((String) item.get("name"), (Boolean) item.get("enabled"),
                        (Integer) item.get("comparison"), (Integer) item.get("percent"),
                        (Integer) item.get("supply"), (Integer) item.get("power"), (Integer) item.get("theme")));
            }
        } catch (JSONException | IllegalArgumentException | ClassCastException invalid) {
            // Skipping a broken entry could accidentally promote a lower-priority override.
            rules.clear();
        }
        return rules;
    }
}
