package com.ccs.mint.ui;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.rules.ExternalResource;

import java.util.Map;

import static org.junit.Assert.assertTrue;

/**
 * Runs a test with one look of the workspace, with every window open. The look and the places of the windows belong to
 * the user of the device, who gets them back.
 */
final class LookRule extends ExternalResource {
    private final WorkspaceLook look;
    private SharedPreferences settings;
    private Map<String, ?> kept;

    LookRule(WorkspaceLook look) { this.look = look; }

    @Override protected void before() {
        final Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        settings = target.getSharedPreferences("mint_ui", Context.MODE_PRIVATE);
        kept = Map.copyOf(settings.getAll());
        look.save(target);
        assertTrue(settings.edit().remove("windows_closed").commit());
    }

    @Override protected void after() {
        SharedPreferences.Editor edit = settings.edit().clear();
        for (Map.Entry<String, ?> entry : kept.entrySet()) {
            if (entry.getValue() instanceof String value) edit.putString(entry.getKey(), value);
            else if (entry.getValue() instanceof Integer value) edit.putInt(entry.getKey(), value);
            else if (entry.getValue() instanceof Float value) edit.putFloat(entry.getKey(), value);
            else if (entry.getValue() instanceof Long value) edit.putLong(entry.getKey(), value);
            else if (entry.getValue() instanceof Boolean value) edit.putBoolean(entry.getKey(), value);
            else throw new AssertionError("a setting of another kind: " + entry.getKey());
        }
        assertTrue(edit.commit());
    }
}
