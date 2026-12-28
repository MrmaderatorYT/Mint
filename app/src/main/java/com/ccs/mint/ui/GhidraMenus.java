package com.ccs.mint.ui;

import android.app.Activity;
import android.content.res.Configuration;
import android.graphics.Color;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.widget.PopupMenu;
import androidx.core.view.MenuCompat;
import androidx.core.view.ViewCompat;

import com.ccs.mint.R;
import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.color.MaterialColors;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/** The menu bar and the toolbar of a large screen, the menus of a phone, and the menus that open at a point. */
final class GhidraMenus {
    interface Host {
        boolean isAvailable(@NonNull GhidraAction action);
        void run(@NonNull GhidraAction action);
    }

    /** A line of a menu. {@code checked} is null unless the line is a switch. */
    record Item(@NonNull CharSequence label, @Nullable GhidraAction action, boolean enabled, @Nullable Boolean checked, @NonNull Runnable run) {
        Item(@NonNull CharSequence label, @NonNull Runnable run) { this(label, null, true, null, run); }
    }

    private final Activity activity;
    private final Host host;
    private final View point;
    private final Map<GhidraAction, ImageButton> tools = new EnumMap<>(GhidraAction.class);
    @Nullable private PopupMenu popup;
    @Nullable private BottomSheetDialog sheet;

    GhidraMenus(@NonNull Activity activity, @NonNull Host host) {
        this.activity = activity;
        this.host = host;
        point = activity.findViewById(R.id.menu_anchor);
        LayoutInflater inflater = activity.getLayoutInflater();
        ViewGroup bar = activity.findViewById(R.id.menu_bar);
        if (bar != null) for (GhidraAction.Menu menu : GhidraAction.Menu.values()) {
            TextView title = (TextView) inflater.inflate(R.layout.menu_title, bar, false);
            title.setText(menu.label);
            title.setOnClickListener(view -> open(title, items(menu.groups, host::run)));
            bar.addView(title);
        }
        ViewGroup toolbar = activity.findViewById(R.id.tool_bar);
        for (int group = 0; toolbar != null && group < GhidraAction.TOOLBAR.length; group++) {
            if (group > 0) inflater.inflate(R.layout.tool_divider, toolbar, true);
            for (GhidraAction.Tool tool : GhidraAction.TOOLBAR[group]) {
                ImageButton button = (ImageButton) inflater.inflate(R.layout.window_action, toolbar, false);
                String label = activity.getString(tool.action().label), key = tool.action().shortcut();
                button.setImageResource(tool.icon());
                button.setContentDescription(label);
                button.setTooltipText(key.isEmpty() ? label : label + "  (" + key + ")");
                button.setOnClickListener(view -> host.run(tool.action()));
                toolbar.addView(button);
                tools.put(tool.action(), button);
            }
        }
    }

    /** Dims the buttons of the toolbar that have nothing to do. */
    void update() {
        tools.forEach((action, button) -> {
            boolean available = host.isAvailable(action);
            button.setEnabled(available);
            button.setImageAlpha(available ? 255 : 97);
        });
    }

    /** The lines for some actions. {@code run} gets the chosen one. */
    @NonNull
    List<List<Item>> items(@NonNull GhidraAction[][] groups, @NonNull Consumer<GhidraAction> run) {
        List<List<Item>> out = new ArrayList<>();
        for (GhidraAction[] group : groups) {
            List<Item> items = new ArrayList<>();
            for (GhidraAction action : group) items.add(new Item(activity.getString(action.label), action, host.isAvailable(action), null, () -> run.accept(action)));
            out.add(items);
        }
        return out;
    }

    /** Opens a menu below a view. A line separates the groups. */
    void open(@NonNull View anchor, @NonNull List<List<Item>> groups) {
        dismiss();
        popup = new PopupMenu(activity, anchor);
        Menu menu = popup.getMenu();
        MenuCompat.setGroupDividerEnabled(menu, true);
        boolean keyboard = activity.getResources().getConfiguration().keyboard != Configuration.KEYBOARD_NOKEYS;
        for (int group = 0; group < groups.size(); group++) for (Item item : groups.get(group)) {
            String key = keyboard && item.action != null ? item.action.shortcut() : "";
            MenuItem line = menu.add(group + 1, Menu.NONE, Menu.NONE, key.isEmpty() ? item.label : withKey(item.label, key));
            line.setEnabled(item.enabled);
            if (item.checked != null) line.setCheckable(true).setChecked(item.checked);
            line.setOnMenuItemClickListener(chosen -> {
                item.run.run();
                return true;
            });
        }
        popup.show();
    }

    /** Android has a place for the key of a menu line, but most devices never show it. */
    private CharSequence withKey(CharSequence label, String key) {
        int dimmed = MaterialColors.getColor(activity, com.google.android.material.R.attr.colorOutline, Color.GRAY);
        return new SpannableStringBuilder(label).append("    ").append(key, new ForegroundColorSpan(dimmed), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    /** Opens a menu at a point of the screen. */
    void open(float x, float y, @NonNull List<List<Item>> groups) {
        int[] corner = new int[2];
        View root = (View) point.getParent();
        root.getLocationOnScreen(corner);
        point.setX(x - corner[0]);
        // The keyboard can have moved the workspace up.
        point.setY(y - corner[1] + root.getScrollY());
        open(point, groups);
    }

    /** The menu bar of a phone: one menu under another, one of them open at a time. */
    void openSheet() {
        dismiss();
        sheet = new BottomSheetDialog(activity);
        LinearLayout content = new LinearLayout(activity);
        content.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(16 * activity.getResources().getDisplayMetrics().density);
        content.setPadding(padding, padding, padding, padding);
        LinearLayout.LayoutParams wide = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        List<Runnable> closers = new ArrayList<>();
        for (GhidraAction.Menu menu : GhidraAction.Menu.values()) {
            String name = activity.getString(menu.label);
            LinearLayout lines = new LinearLayout(activity);
            lines.setOrientation(LinearLayout.VERTICAL);
            MaterialButton heading = new MaterialButton(activity, null, com.google.android.material.R.attr.materialButtonOutlinedStyle);
            heading.setAllCaps(false);
            heading.setContentDescription(name);
            Runnable close = () -> {
                lines.setVisibility(View.GONE);
                heading.setText(name + "  ▾");
                ViewCompat.setStateDescription(heading, activity.getString(R.string.help_collapsed));
            };
            close.run();
            closers.add(close);
            heading.setOnClickListener(view -> {
                boolean open = lines.getVisibility() != View.VISIBLE;
                closers.forEach(Runnable::run);
                if (!open) return;
                lines.setVisibility(View.VISIBLE);
                heading.setText(name + "  ▴");
                ViewCompat.setStateDescription(heading, activity.getString(R.string.help_expanded));
            });
            for (GhidraAction[] group : menu.groups) for (GhidraAction action : group) {
                MaterialButton line = new MaterialButton(activity, null, androidx.appcompat.R.attr.borderlessButtonStyle);
                line.setText(action.label);
                line.setAllCaps(false);
                line.setSingleLine(false);
                line.setMaxLines(3);
                line.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
                line.setEnabled(host.isAvailable(action));
                line.setOnClickListener(view -> {
                    dismiss();
                    host.run(action);
                });
                lines.addView(line, wide);
            }
            content.addView(heading, wide);
            content.addView(lines);
        }
        ScrollView scroll = new ScrollView(activity);
        scroll.addView(content);
        sheet.setContentView(scroll);
        sheet.show();
    }

    void dismiss() {
        if (popup != null) popup.dismiss();
        if (sheet != null) sheet.dismiss();
        popup = null;
        sheet = null;
    }
}
