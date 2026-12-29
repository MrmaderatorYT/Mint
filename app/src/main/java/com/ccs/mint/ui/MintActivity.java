package com.ccs.mint.ui;

import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.net.Uri;
import android.os.Bundle;
import android.os.LocaleList;
import android.os.PowerManager;
import android.view.Display;
import android.view.WindowManager;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.content.ContextCompat;
import androidx.lifecycle.Lifecycle;

import com.ccs.mint.R;

import java.util.Locale;

/** App-scoped appearance and energy policy. No service or device setting is needed. */
abstract class MintActivity extends AppCompatActivity {
    static final String ENGLISH = "en";
    static final String UKRAINIAN = "uk";
    private static final String LANGUAGE = "language";
    static final String PATREON = "https://www.patreon.com/c/cybercraft_studio";
    private static final int[] ACCENTS = {0, R.style.MintOcean, R.style.MintIris, R.style.MintHoney, R.style.MintRose};

    private UiSettings applied, current;
    private boolean refreshPending, refreshPosted, recreating;
    /** Shows the page for supporting Mint in the browser. Mint itself never goes online for it. */
    final void openPatreon() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(PATREON)));
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, getString(R.string.support_no_browser, PATREON), Toast.LENGTH_LONG).show();
        }
    }

    private final BroadcastReceiver batteryChanges = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (isInitialStickyBroadcast()) return;
            refreshSettings();
            onBatteryChanged();
        }
    };

    @Override
    protected void attachBaseContext(Context base) {
        current = applied = UiSettings.load(base);
        int mode = current.theme == UiSettings.SYSTEM ? AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
                : current.theme == UiSettings.LIGHT ? AppCompatDelegate.MODE_NIGHT_NO : AppCompatDelegate.MODE_NIGHT_YES;
        getDelegate().setLocalNightMode(mode);
        Configuration override = new Configuration();
        override.setLocales(new LocaleList(Locale.forLanguageTag(current.language)));
        if (current.number(UiSettings.SCALE) != 100)
            override.fontScale = base.getResources().getConfiguration().fontScale * current.number(UiSettings.SCALE) / 100f;
        super.attachBaseContext(base.createConfigurationContext(override));
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (current.theme == UiSettings.OLED) getTheme().applyStyle(R.style.MintBlack, true);
        int accent = ACCENTS[current.number(UiSettings.ACCENT)];
        if (accent != 0) getTheme().applyStyle(accent, true);
    }

    @Override public void setContentView(int layout) {
        super.setContentView(layout);
        current.applyInterface(findViewById(android.R.id.content));
    }

    final UiSettings uiSettings() { return current; }

    final void openSettings() {
        Intent intent = new Intent(this, SettingsActivity.class);
        if (current.reduceMotion()) intent.addFlags(Intent.FLAG_ACTIVITY_NO_ANIMATION);
        startActivity(intent);
    }

    @Override protected void onStart() {
        super.onStart();
        IntentFilter filter = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
        filter.addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED);
        ContextCompat.registerReceiver(this, batteryChanges, filter, ContextCompat.RECEIVER_NOT_EXPORTED);
        refreshSettings();
    }

    @Override protected void onStop() {
        unregisterReceiver(batteryChanges);
        super.onStop();
    }

    @Override public void onWindowFocusChanged(boolean focused) {
        super.onWindowFocusChanged(focused);
        if (focused) retryVisualRefresh();
    }

    @Override protected void onPostResume() {
        super.onPostResume();
        // When the settings close before this window has stopped behind them, onStart does not run again.
        refreshSettings();
    }

    protected boolean allowVisualRefresh() { return true; }
    protected void onPowerProfileChanged() {}
    protected void onBatteryChanged() {}

    final void retryVisualRefresh() {
        if (!refreshPending || refreshPosted || recreating || isFinishing() || isDestroyed()) return;
        refreshPosted = true;
        getWindow().getDecorView().postOnAnimation(() -> {
            refreshPosted = false;
            refreshWhenReady();
        });
    }

    private void refreshWhenReady() {
        if (!refreshPending || recreating || isFinishing() || isDestroyed() || !hasWindowFocus()
                || !getLifecycle().getCurrentState().isAtLeast(Lifecycle.State.RESUMED) || !allowVisualRefresh()) return;
        recreating = true;
        recreate();
    }

    final void refreshSettings() {
        UiSettings old = current;
        current = UiSettings.load(this);
        applyWindowPolicy();
        refreshPending = applied.appearanceChanged(current)
                || (this instanceof WorkspaceActivity && applied.codeChanged(current));
        if (old.power != current.power || old.reduceMotion() != current.reduceMotion()) onPowerProfileChanged();
        retryVisualRefresh();
    }

    private void applyWindowPolicy() {
        boolean workspace = this instanceof WorkspaceActivity;
        WindowManager.LayoutParams params = getWindow().getAttributes();
        int awake = WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON;
        if (workspace && current.stayAwake()) params.flags |= awake;
        else params.flags &= ~awake;
        int brightness = current.number(UiSettings.BRIGHTNESS);
        params.screenBrightness = workspace && current.saver() && brightness > 0
                ? Math.max(0.1f, brightness / 100f) : WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE;
        params.preferredRefreshRate = 0;
        if (current.saver() || current.power == UiSettings.PERFORMANCE) {
            Display display = getWindowManager().getDefaultDisplay();
            Display.Mode active = display.getMode();
            float target = active.getRefreshRate();
            for (Display.Mode mode : display.getSupportedModes()) {
                if (mode.getPhysicalWidth() != active.getPhysicalWidth()
                        || mode.getPhysicalHeight() != active.getPhysicalHeight()) continue;
                if (current.saver() && mode.getRefreshRate() >= 48)
                    target = Math.min(target, mode.getRefreshRate());
                if (!current.saver()) target = Math.max(target, mode.getRefreshRate());
            }
            params.preferredRefreshRate = target;
        }
        getWindow().setAttributes(params);
    }

    static Context localized(Context context) {
        Configuration override = new Configuration();
        override.setLocales(new LocaleList(Locale.forLanguageTag(language(context))));
        return context.createConfigurationContext(override);
    }

    static String language(Context context) {
        return UKRAINIAN.equals(settings(context).getString(LANGUAGE, ENGLISH)) ? UKRAINIAN : ENGLISH;
    }

    void chooseLanguage(String language) {
        if (language.equals(language(this))) return;
        settings(this).edit().putString(LANGUAGE, language).apply();
        recreate();
    }

    private static SharedPreferences settings(Context context) {
        return context.getSharedPreferences("mint_ui", Context.MODE_PRIVATE);
    }
}
