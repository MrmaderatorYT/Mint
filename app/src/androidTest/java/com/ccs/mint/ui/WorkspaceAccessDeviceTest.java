package com.ccs.mint.ui;

import android.app.Instrumentation;
import android.content.ClipData;
import android.content.Context;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.os.SystemClock;
import android.text.Layout;
import android.text.Selection;
import android.text.Spannable;
import android.view.ContextThemeWrapper;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.MotionEvent;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.FrameLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.core.graphics.ColorUtils;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import com.ccs.mint.R;
import com.ccs.mint.ui.components.GraphView;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.Collections;
import java.util.Locale;
import java.util.concurrent.FutureTask;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.swipeUp;
import static androidx.test.espresso.matcher.RootMatchers.isDialog;
import static org.hamcrest.Matchers.sameInstance;
import static org.junit.Assert.*;

/** Local configuration overrides and generated labels. No device settings or clipboard writes. */
@RunWith(AndroidJUnit4.class)
public final class WorkspaceAccessDeviceTest {
    /** The folder Documents/Mint belongs to the user of the device. */
    @org.junit.Rule public final ProjectFolderRule projectFolder = new ProjectFolderRule();

    private static final String ADDRESS = "0xfedcba9876543210";
    private static final String NAME = "lookup_перевірити_довге_імʼя_функції_"
            + "with_a_long_unbroken_symbol_name_and_an_unambiguous_end_9876543210";
    private final Instrumentation instrumentation = InstrumentationRegistry.getInstrumentation();

    private void onMain(Runnable action) throws Exception {
        FutureTask<Void> task = new FutureTask<>(action, null);
        instrumentation.runOnMainSync(task);
        task.get();
    }

    private Context local(String language, boolean dark, boolean wide) {
        Configuration config = new Configuration();
        config.setLocale(Locale.forLanguageTag(language));
        config.uiMode = dark ? Configuration.UI_MODE_NIGHT_YES : Configuration.UI_MODE_NIGHT_NO;
        config.orientation = wide ? Configuration.ORIENTATION_LANDSCAPE : Configuration.ORIENTATION_PORTRAIT;
        config.screenWidthDp = wide ? 640 : 360;
        config.screenHeightDp = wide ? 360 : 640;
        config.smallestScreenWidthDp = 360;
        config.fontScale = 1.4f;
        return new ContextThemeWrapper(instrumentation.getTargetContext().createConfigurationContext(config),
                R.style.Theme_Mint);
    }

    private static void layout(View view, int widthDp, int heightDp) {
        float density = view.getResources().getDisplayMetrics().density;
        int w = Math.round(widthDp * density), h = Math.round(heightDp * density);
        view.measure(View.MeasureSpec.makeMeasureSpec(w, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(h, View.MeasureSpec.EXACTLY));
        view.layout(0, 0, w, h);
    }

    private static void complete(TextView label) {
        Layout lines = label.getLayout();
        String text = label.getText().toString();
        assertTrue(text, !text.isEmpty() && lines != null && lines.getLineCount() > 0);
        assertEquals(text, text.length(), lines.getLineEnd(lines.getLineCount() - 1));
        for (int i = 0; i < lines.getLineCount(); i++) assertEquals(text, 0, lines.getEllipsisCount(i));
        assertTrue(text, lines.getHeight() <= label.getHeight()
                - label.getCompoundPaddingTop() - label.getCompoundPaddingBottom());
    }

    private static void action(View root, int id, String expected) {
        View view = root.findViewById(id);
        assertTrue(expected, view.isFocusable() && view.isClickable() && view.getWidth() > 0);
        assertEquals(expected, view.getContentDescription().toString());
    }

    private static ScrollView preview(Context context, String language) {
        PatchDialogCode formatter = new PatchDialogCode(context, new Highlighter(context));
        StringBuilder lines = new StringBuilder();
        for (int i = 0; i < 24; i++) lines.append(NAME).append('_').append(i).append('\n');
        CharSequence report = formatter.preview(0xfedcba9876543210L, lines.toString(), "01", "02", "x86-64", 1);
        UiSettings settings = new UiSettings(Collections.singletonMap(UiSettings.CODE_SIZE, 22),
                language, PowerRules.State.UNKNOWN);
        return formatter.scrollView(report, settings);
    }

    @Test public void bilingualWorkspaceAndPreviewAtLargeScale() throws Exception {
        onMain(() -> {
            for (String language : new String[]{"uk", "en"}) {
                for (boolean dark : new boolean[]{false, true}) {
                    for (boolean wide : new boolean[]{false, true}) {
                        Context context = local(language, dark, wide);
                        boolean uk = language.equals("uk");
                        Configuration config = context.getResources().getConfiguration();
                        assertEquals(1.4f, config.fontScale, .01f);
                        assertEquals(dark ? Configuration.UI_MODE_NIGHT_YES : Configuration.UI_MODE_NIGHT_NO,
                                config.uiMode & Configuration.UI_MODE_NIGHT_MASK);
                        View root = LayoutInflater.from(context).inflate(R.layout.activity_workspace, null);
                        root.findViewById(R.id.empty).setVisibility(View.GONE);
                        root.findViewById(R.id.opening_status).setVisibility(View.VISIBLE);
                        TextView phase = root.findViewById(R.id.opening_phase);
                        phase.setText(R.string.ws_edit_analyzing);
                        layout(root, config.screenWidthDp, config.screenHeightDp);
                        action(root, R.id.help, uk ? "Довідка" : "Help");
                        action(root, R.id.project_actions, uk ? "Дії з проєктом" : "Project actions");
                        action(root, R.id.return_to_welcome, uk ? "Повернутися на стартовий екран" : "Return to start screen");
                        TextView stop = root.findViewById(R.id.cancel_analysis);
                        assertEquals(uk ? "Зупинити" : "Stop", stop.getText().toString());
                        assertEquals(View.ACCESSIBILITY_LIVE_REGION_POLITE, phase.getAccessibilityLiveRegion());
                        complete(phase);
                        complete(stop);
                        int surface = MaterialColors.getColor(root, com.google.android.material.R.attr.colorSurface);
                        double ratio = ColorUtils.calculateContrast(phase.getCurrentTextColor(), surface);
                        assertTrue("Status text contrast " + ratio, ratio >= 4.5);

                        ScrollView scroll = preview(context, language);
                        layout(scroll, config.screenWidthDp - 48, config.screenHeightDp / 2);
                        TextView code = (TextView) scroll.getChildAt(0);
                        String body = code.getText().toString();
                        assertTrue(body, body.startsWith((uk ? "Патч за адресою " : "Patch at ") + ADDRESS));
                        assertTrue(body.contains(NAME + "_23"));
                        assertTrue(body.endsWith(context.getString(R.string.patch_preview_instruction)));
                        assertTrue(code.isTextSelectable());
                        complete(code);
                        assertTrue(scroll.canScrollVertically(1));
                        scroll.scrollTo(0, code.getHeight());
                        assertTrue(scroll.getScrollY() > 0);
                        assertFalse(scroll.canScrollVertically(1));
                        assertTrue(code.getBottom() <= scroll.getScrollY() + scroll.getHeight());
                    }
                }
            }
        });
    }

    @Test public void touchScrollKeyboardSelectionAndLocalCopy() {
        try (ActivityScenario<SettingsActivity> host = ActivityScenario.launch(SettingsActivity.class)) {
            AlertDialog[] dialog = new AlertDialog[1];
            ScrollView[] report = new ScrollView[1];
            host.onActivity(activity -> {
                report[0] = preview(activity, activity.uiSettings().language);
                dialog[0] = new MaterialAlertDialogBuilder(activity)
                        .setView(report[0]).setPositiveButton(R.string.ws_close, null).show();
            });
            try {
                onView(sameInstance((View) report[0])).inRoot(isDialog()).perform(swipeUp());
                host.onActivity(activity -> {
                    assertTrue(report[0].getScrollY() > 0);
                    TextView code = (TextView) report[0].getChildAt(0);
                    assertTrue(code.requestFocus());
                    Spannable text = (Spannable) code.getText();
                    Selection.setSelection(text, 0);
                    assertFalse(code.hasSelection());
                    long now = SystemClock.uptimeMillis();
                    KeyEvent selectAll = new KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_A,
                            0, KeyEvent.META_CTRL_ON);
                    assertTrue(code.dispatchKeyShortcutEvent(selectAll));
                    assertEquals(0, code.getSelectionStart());
                    assertEquals(text.length(), code.getSelectionEnd());
                    int start = text.toString().indexOf(ADDRESS);
                    assertTrue(start >= 0);
                    Selection.setSelection(text, start, start + ADDRESS.length());
                    AccessibilityNodeInfo info = code.createAccessibilityNodeInfo();
                    assertTrue(info.getActionList().contains(AccessibilityNodeInfo.AccessibilityAction.ACTION_COPY));
                    // Exercise the copy payload without dispatching the global clipboard action.
                    ClipData local = ClipData.newPlainText("address", text.subSequence(
                            code.getSelectionStart(), code.getSelectionEnd()).toString());
                    assertEquals(ADDRESS, local.getItemAt(0).getText().toString());
                });
            } finally {
                host.onActivity(activity -> dialog[0].dismiss());
            }
        }
    }

    private static int nodeWidth(GraphView graph) {
        int w = graph.getWidth(), h = graph.getHeight();
        Bitmap image = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
        graph.draw(new Canvas(image));
        int[] row = new int[w];
        image.getPixels(row, 0, w, 0, h / 2, w, 1);
        image.recycle();
        int left = 0, right = w - 1;
        while (left < w && row[left] == row[0]) left++;
        while (right > left && row[right] == row[0]) right--;
        return right - left + 1;
    }

    private static void fingers(GraphView graph, long down, int time, int action, int count, float distance) {
        MotionEvent.PointerProperties[] tools = new MotionEvent.PointerProperties[count];
        MotionEvent.PointerCoords[] points = new MotionEvent.PointerCoords[count];
        for (int i = 0; i < count; i++) {
            tools[i] = new MotionEvent.PointerProperties();
            tools[i].id = i;
            tools[i].toolType = MotionEvent.TOOL_TYPE_FINGER;
            points[i] = new MotionEvent.PointerCoords();
            points[i].x = graph.getWidth() * (.5f + (i == 0 ? -distance : distance));
            points[i].y = graph.getHeight() * .5f;
            points[i].pressure = 1f;
        }
        MotionEvent event = MotionEvent.obtain(down, down + time, action, count, tools, points,
                0, 0, 1, 1, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, 0);
        try {
            assertTrue(graph.dispatchTouchEvent(event));
        } finally {
            event.recycle();
        }
    }

    @Test public void twoFingerZoomEnlargesTheRenderedNode() throws Exception {
        onMain(() -> {
            Context context = local("en", false, true);
            FrameLayout parent = new FrameLayout(context);
            GraphView graph = new GraphView(context);
            parent.addView(graph);
            layout(parent, 480, 240);
            graph.setNodes(Collections.singletonList(new GraphView.Node(1, "0x1234")));
            // The default layer layout reserves a gap after the last node.
            // Focus its center under the pinch midpoint and measurement row.
            graph.focus(1);
            int before = nodeWidth(graph);
            assertTrue(before > 0);
            long down = SystemClock.uptimeMillis();
            int second = 1 << MotionEvent.ACTION_POINTER_INDEX_SHIFT;
            fingers(graph, down, 0, MotionEvent.ACTION_DOWN, 1, .10f);
            fingers(graph, down, 10, MotionEvent.ACTION_POINTER_DOWN | second, 2, .10f);
            fingers(graph, down, 20, MotionEvent.ACTION_MOVE, 2, .17f);
            fingers(graph, down, 30, MotionEvent.ACTION_MOVE, 2, .24f);
            fingers(graph, down, 40, MotionEvent.ACTION_MOVE, 2, .33f);
            fingers(graph, down, 50, MotionEvent.ACTION_POINTER_UP | second, 2, .33f);
            fingers(graph, down, 60, MotionEvent.ACTION_UP, 1, .33f);
            int after = nodeWidth(graph);
            assertTrue(before + " -> " + after, after > before * 1.2f);
        });
    }
}
