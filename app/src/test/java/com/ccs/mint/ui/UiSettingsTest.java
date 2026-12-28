package com.ccs.mint.ui;

import com.ccs.mint.ui.PowerRules.Rule;
import com.ccs.mint.ui.PowerRules.State;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static com.ccs.mint.ui.UiSettings.*;
import static org.junit.Assert.*;

/** Exercise settings resolution without querying an Android device. */
public class UiSettingsTest {
    private static final State BATTERY = new State(60, false, false, false);
    private static final State CONNECTED = new State(100, true, false, false);
    private static final State SYSTEM_SAVER = new State(15, false, false, true);

    private static UiSettings settings(Map<String, ?> values, State state) {
        return new UiSettings(values, "uk", state);
    }

    private static UiSettings with(String key, Object value) {
        return settings(Collections.singletonMap(key, value), BATTERY);
    }

    @Test public void emptyPreferencesPreserveWorkspaceDefaults() {
        UiSettings defaults = settings(Collections.emptyMap(), State.UNKNOWN);
        assertEquals("uk", defaults.language);
        assertEquals(SYSTEM, defaults.theme);
        assertEquals(SYSTEM, defaults.number(POWER));
        assertEquals(BALANCED, defaults.power);
        assertEquals(120, defaults.progressIntervalMs());
        assertEquals(100, defaults.number(SCALE));
        assertEquals(12, defaults.codeSize());
        assertEquals(1f, defaults.lineSpacing(), 0f);
        assertFalse(defaults.wrapLines());
        assertFalse(defaults.compactRows());
        assertTrue(defaults.syntaxColors());
        assertFalse(defaults.stayAwake());
        assertFalse(defaults.reduceMotion());
        assertTrue(defaults.enabled(AUTOMATIC));
        assertTrue(defaults.rules.isEmpty());
        assertNull(defaults.active);
    }

    @Test public void outOfRangeOrMistypedChoicesUseSafeDefaults() {
        Object[][] ranges = {
                {SCALE, 85, 140, 100}, {CODE_SIZE, 10, 22, 12}, {SPACING, 100, 160, 100},
                {FONT, 0, 4, 0}, {CODE_FONT, 0, 3, 0}, {ACCENT, 0, 4, 0},
                {AWAKE, 0, 2, 0}, {BRIGHTNESS, 0, 80, 0}, {POWER, 0, 3, 0}, {THEME, 0, 3, 0}
        };
        for (Object[] range : ranges) {
            String key = (String) range[0];
            int min = (Integer) range[1], max = (Integer) range[2], fallback = (Integer) range[3];
            assertEquals(key, min, with(key, min).number(key));
            assertEquals(key, max, with(key, max).number(key));
            for (Object bad : new Object[]{min - 1, max + 1, "1", true, 1L, null}) {
                assertEquals(key, fallback, with(key, bad).number(key));
            }
        }
        assertTrue(with(COLORS, "false").syntaxColors());
        assertFalse(with(WRAP, 1).wrapLines());
        assertTrue(with(RULES, false).rules.isEmpty());
        assertTrue(with(RULES, "[{}]").rules.isEmpty());
        assertEquals(1.6f, with(SPACING, 160).lineSpacing(), 0.0001f);
    }

    @Test public void overridesAreTemporaryAndIndependentOfManualChoices() {
        Rule full = new Rule("Full", true, PowerRules.EQ, 100, PowerRules.PLUGGED, PERFORMANCE, LIGHT);
        Rule high = new Rule("High", true, PowerRules.GT, 50, PowerRules.ANY, PowerRules.UNCHANGED, OLED);
        Map<String, Object> values = new HashMap<>();
        values.put(THEME, DARK);
        values.put(POWER, SAVER);
        values.put(RULES, PowerRules.encode(Arrays.asList(full, high)));
        UiSettings plugged = settings(values, CONNECTED);
        assertSame(plugged.rules.get(0), plugged.active);
        assertEquals(LIGHT, plugged.theme);
        assertEquals(PERFORMANCE, plugged.power);
        assertEquals(80, plugged.progressIntervalMs());
        assertEquals(DARK, plugged.number(THEME));
        assertEquals(SAVER, plugged.number(POWER));

        UiSettings highCharge = settings(values, BATTERY);
        assertSame(highCharge.rules.get(1), highCharge.active);
        assertEquals(OLED, highCharge.theme);
        assertTrue(highCharge.saver());
        UiSettings lowerCharge = settings(values, new State(50, false, false, false));
        assertNull(lowerCharge.active);
        assertEquals(DARK, lowerCharge.theme);
        assertEquals(SAVER, lowerCharge.power);

        values.put(AUTOMATIC, false);
        UiSettings disabled = settings(values, CONNECTED);
        assertNull(disabled.active);
        assertEquals(DARK, disabled.theme);
        assertEquals(SAVER, disabled.power);
        assertEquals(2, disabled.rules.size());
    }

    @Test public void systemActionFollowsSaverAndLeavesManualThemeAlone() {
        Rule followSystem = new Rule("", true, PowerRules.GE, 0, PowerRules.ANY, SYSTEM, PowerRules.UNCHANGED);
        Map<String, Object> values = new HashMap<>();
        values.put(THEME, LIGHT);
        values.put(POWER, PERFORMANCE);
        values.put(RULES, PowerRules.encode(Collections.singletonList(followSystem)));
        UiSettings low = settings(values, SYSTEM_SAVER);
        assertEquals(SAVER, low.power);
        assertEquals(LIGHT, low.theme);
        assertEquals(800, low.progressIntervalMs());
        assertTrue(low.reduceMotion());
        UiSettings normal = settings(values, BATTERY);
        assertEquals(BALANCED, normal.power);
        assertFalse(normal.reduceMotion());
        assertFalse(low.appearanceChanged(normal));
        assertFalse(low.codeChanged(normal));
        assertEquals(PERFORMANCE, settings(values, State.UNKNOWN).power);
    }

    @Test public void saverOverridesScreenLockPreferencesEvenWhenPlugged() {
        Map<String, Object> values = new HashMap<>();
        assertFalse(settings(values, CONNECTED).stayAwake());
        values.put(AWAKE, 1);
        assertFalse(settings(values, BATTERY).stayAwake());
        assertTrue(settings(values, CONNECTED).stayAwake());
        values.put(AWAKE, 2);
        assertTrue(settings(values, BATTERY).stayAwake());
        assertFalse(settings(values, SYSTEM_SAVER).stayAwake());
        values.put(POWER, SAVER);
        assertFalse(settings(values, CONNECTED).stayAwake());
        assertTrue(settings(values, CONNECTED).reduceMotion());
        assertTrue(with(MOTION, true).reduceMotion());
    }

    @Test public void changesAreClassifiedByEffectiveAppearanceAndCodeFormatting() {
        UiSettings base = settings(Collections.emptyMap(), BATTERY);
        assertTrue(base.appearanceChanged(new UiSettings(Collections.emptyMap(), "en", BATTERY)));
        for (String key : new String[]{THEME, FONT, SCALE, ACCENT}) {
            UiSettings next = with(key, SCALE.equals(key) ? 115 : 1);
            assertTrue(key, base.appearanceChanged(next));
            assertFalse(key, base.codeChanged(next));
        }
        for (UiSettings next : Arrays.asList(with(CODE_SIZE, 16), with(CODE_FONT, 2), with(SPACING, 120),
                with(BOLD, true), with(WRAP, true), with(COMPACT, true), with(COLORS, false))) {
            assertFalse(base.appearanceChanged(next));
            assertTrue(base.codeChanged(next));
        }
        for (UiSettings next : Arrays.asList(with(POWER, SAVER), with(AWAKE, 2), with(BRIGHTNESS, 40),
                with(MOTION, true), with(AUTOMATIC, false), with(CODE_SIZE, 100))) {
            assertFalse(base.appearanceChanged(next));
            assertFalse(base.codeChanged(next));
        }
        Rule dark = new Rule("", true, PowerRules.EQ, 100, PowerRules.ANY, PowerRules.UNCHANGED, DARK);
        Map<String, String> values = Collections.singletonMap(RULES, PowerRules.encode(Collections.singletonList(dark)));
        assertTrue(settings(values, BATTERY).appearanceChanged(settings(values, CONNECTED)));
        assertFalse(with(THEME, DARK).appearanceChanged(settings(values, CONNECTED)));
    }
}
