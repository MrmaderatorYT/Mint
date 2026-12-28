package com.ccs.mint.ui;

import com.ccs.mint.ui.PowerRules.Rule;
import com.ccs.mint.ui.PowerRules.State;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static com.ccs.mint.ui.PowerRules.*;
import static org.junit.Assert.*;

public class PowerRulesTest {
    private static State battery(int percent) {
        return new State(percent, false, false, false);
    }

    private static Rule when(int comparison, int level, int supply) {
        return new Rule("", true, comparison, level, supply, 2, UNCHANGED);
    }

    @Test public void exactFullChargeTakesPriorityOverAboveHalfUntilBatteryFalls() {
        Rule full = new Rule("Full", true, EQ, 100, ANY, 3, 1);
        Rule aboveHalf = new Rule("Above half", true, GT, 50, ANY, 1, UNCHANGED);
        List<Rule> rules = Arrays.asList(full, aboveHalf);
        assertNull(active(rules, battery(50)));
        assertSame(aboveHalf, active(rules, battery(51)));
        assertSame(full, active(rules, new State(100, true, false, false)));
        assertSame(aboveHalf, active(rules, battery(99)));
        assertNull(active(rules, battery(49)));
        Collections.swap(rules, 0, 1);
        assertSame(aboveHalf, active(rules, battery(100)));
    }

    @Test public void comparisonsIncludeOnlyRequestedBoundaries() {
        for (int threshold : new int[]{0, 1, 50, 99, 100}) {
            for (int percent = 0; percent <= 100; percent++) {
                State state = battery(percent);
                if (threshold > 0) assertEquals(percent < threshold, when(LT, threshold, ANY).matches(state));
                assertEquals(percent <= threshold, when(LE, threshold, ANY).matches(state));
                assertEquals(percent == threshold, when(EQ, threshold, ANY).matches(state));
                assertEquals(percent >= threshold, when(GE, threshold, ANY).matches(state));
                if (threshold < 100) assertEquals(percent > threshold, when(GT, threshold, ANY).matches(state));
            }
        }
    }

    @Test public void levelAndPowerConditionMustBothHold() {
        State charging = new State(50, true, true, false);
        State paused = new State(50, true, false, false);
        State saver = new State(40, false, false, true);
        assertTrue(when(EQ, 50, PLUGGED).matches(paused));
        assertFalse(when(EQ, 50, CHARGING).matches(paused));
        assertTrue(when(EQ, 50, CHARGING).matches(charging));
        assertFalse(when(GT, 50, CHARGING).matches(charging));
        assertFalse(when(ANY, 0, UNPLUGGED).matches(paused));
        assertTrue(when(ANY, 0, UNPLUGGED).matches(saver));
        assertFalse(when(LE, 50, ON_BATTERY_SAVER).matches(charging));
        assertTrue(when(LE, 50, ON_BATTERY_SAVER).matches(saver));
    }

    @Test public void missingBatteryDoesNotTriggerLowLevelOrUnpluggedRules() {
        Rule low = when(LE, 30, ANY);
        Rule unplugged = when(ANY, 0, UNPLUGGED);
        for (State absent : new State[]{null, State.UNKNOWN, battery(-1), battery(-2), battery(101)}) {
            assertNull(active(Arrays.asList(low, unplugged), absent));
        }
        assertTrue(low.matches(battery(0)));
        assertFalse(when(EQ, 100, ANY).matches(battery(101)));
        State saverOnly = new State(-1, false, false, true);
        assertTrue(when(ANY, 0, ON_BATTERY_SAVER).matches(saverOnly));
        assertFalse(when(LT, 50, ON_BATTERY_SAVER).matches(saverOnly));
    }

    @Test public void roundTripKeepsNamesDisabledRulesAndIndependentActions() {
        Rule disabled = new Rule("Ніч \"OLED\" 🌘", false, LT, 50, ANY, 3, 3);
        Rule themeOnly = new Rule("", true, LE, 25, UNPLUGGED, UNCHANGED, 2);
        Rule powerOnly = new Rule("Auto", true, ANY, 75, PLUGGED, 0, UNCHANGED);
        List<Rule> rules = decode(encode(Arrays.asList(disabled, themeOnly, powerOnly)));
        assertEquals(3, rules.size());
        assertEquals(disabled.name, rules.get(0).name);
        assertFalse(rules.get(0).enabled);
        assertSame(rules.get(1), active(rules, battery(25)));
        assertEquals(UNCHANGED, rules.get(1).power);
        assertEquals(2, rules.get(1).theme);
        assertEquals(75, rules.get(2).percent);
        assertEquals(0, rules.get(2).power);
        assertEquals(UNCHANGED, rules.get(2).theme);
        rules.remove(1);
        assertNull(active(rules, battery(25)));
        assertEquals("[]", encode(new ArrayList<>()));
    }

    @Test public void rejectsImpossibleAndUnconditionalOrEmptyRules() {
        assertFalse(validRule(ANY, 50, ANY, 1, 0));
        assertFalse(validRule(LT, 0, PLUGGED, 1, 1));
        assertFalse(validRule(GT, 100, PLUGGED, 1, 1));
        assertFalse(validRule(EQ, 50, ANY, UNCHANGED, UNCHANGED));
        assertTrue(validRule(ANY, 50, CHARGING, UNCHANGED, 0));
    }

    @Test public void malformedPreferencesCannotPromoteLowerPriorityRules() throws JSONException {
        for (String invalid : new String[]{null, "", "[]oops", "[", "{}", "[null]", "[{}]"}) {
            assertTrue(decode(invalid).isEmpty());
        }
        Rule valid = when(EQ, 50, ANY);
        Object[][] corrupt = {{"enabled", "true"}, {"name", 1}, {"comparison", 6},
                {"comparison", -1}, {"percent", 50.5}, {"percent", "50"}, {"percent", -1},
                {"percent", 101}, {"percent", 4294967346L}, {"supply", 5}, {"power", 4},
                {"power", -2}, {"theme", 4}, {"theme", JSONObject.NULL}};
        for (Object[] change : corrupt) {
            JSONArray data = new JSONArray(encode(Arrays.asList(valid, valid)));
            data.getJSONObject(0).put((String) change[0], change[1]);
            assertTrue(data.toString(), decode(data.toString()).isEmpty());
        }
    }

    @Test public void listLimitsAlsoApplyWhenRestoringPreferences() throws JSONException {
        char[] name = new char[MAX_NAME_LENGTH];
        Arrays.fill(name, '\u0001');
        Rule rule = new Rule(new String(name), true, GE, 10, PLUGGED, 1, 2);
        List<Rule> limit = Collections.nCopies(MAX_RULES, rule);
        assertEquals(MAX_RULES, decode(encode(limit)).size());
        JSONArray tooMany = new JSONArray(encode(Collections.nCopies(MAX_RULES, when(GE, 50, ANY))));
        tooMany.put(tooMany.getJSONObject(0));
        assertTrue(decode(tooMany.toString()).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> encode(Collections.nCopies(MAX_RULES + 1, rule)));
        assertThrows(IllegalArgumentException.class,
                () -> new Rule(rule.name + "x", true, GE, 10, PLUGGED, 1, 2));
    }
}
