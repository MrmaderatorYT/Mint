package com.ccs.mint.ui;

import android.content.Context;
import android.graphics.Color;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.annotation.DrawableRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.core.view.ViewCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.ccs.mint.R;
import com.ccs.mint.ui.components.ToolWindow;
import com.google.android.material.color.MaterialColors;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;

/** A window with a tree or a list, such as the Symbol Tree. A touch opens a folder or goes to the address of an entry. */
final class TreeWindow {
    interface Listener {
        void onOpen(@NonNull TreeNode node);
        /** The children of the entry are wanted. {@link #loaded} shows them. */
        default void onLoad(@NonNull TreeNode node) {}
        /** A long touch or a right click at a point of the screen. */
        default void onMenu(@NonNull TreeNode node, float x, float y) {}
    }

    final ToolWindow window;
    private final Listener listener;
    private final RecyclerView list;
    private final LinearLayoutManager layout;
    private final EditText filter;
    private final Rows adapter = new Rows();
    private final Set<String> open = new HashSet<>();
    private final TouchPoint touch = new TouchPoint();
    private List<TreeNode> roots = new ArrayList<>();
    private Predicate<TreeNode> current = node -> false;

    TreeWindow(@NonNull ToolWindow window, boolean filtered, @NonNull Listener listener) {
        this.window = window;
        this.listener = listener;
        list = window.findViewById(R.id.tree);
        layout = new LinearLayoutManager(window.getContext());
        list.setLayoutManager(layout);
        list.setAdapter(adapter);
        list.setItemAnimator(null);
        // The windows with trees have the same view ids, so the system would mix up their positions.
        list.setSaveEnabled(false);
        list.addOnItemTouchListener(touch);
        list.addOnLayoutChangeListener((view, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            if (right - left != oldRight - oldLeft) list.post(() -> adapter.notifyItemRangeChanged(0, adapter.rows.size(), current));
        });
        filter = window.findViewById(R.id.filter);
        filter.setVisibility(filtered ? View.VISIBLE : View.GONE);
        filter.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable s) {
                adapter.update();
                list.scrollToPosition(0);
            }
        });
    }

    /** Replaces the entries. The folders that were open stay open. */
    void show(@NonNull List<TreeNode> next) {
        roots = next;
        hideMessage();
        adapter.update();
    }

    void message(@NonNull CharSequence text, @StringRes int action, @Nullable Runnable run) {
        roots = new ArrayList<>();
        adapter.update();
        placeholder(window, text, action, run);
    }

    void hideMessage() { window.findViewById(R.id.placeholder).setVisibility(View.GONE); }

    static void placeholder(@NonNull ToolWindow window, @NonNull CharSequence text, @StringRes int action, @Nullable Runnable run) {
        ((TextView) window.findViewById(R.id.placeholder_text)).setText(text);
        TextView button = window.findViewById(R.id.placeholder_action);
        button.setVisibility(run == null ? View.GONE : View.VISIBLE);
        if (run != null) {
            button.setText(action);
            button.setOnClickListener(view -> run.run());
        }
        window.findViewById(R.id.placeholder).setVisibility(View.VISIBLE);
    }

    void open(@NonNull String id) { open.add(id); }

    @NonNull ArrayList<String> openFolders() { return new ArrayList<>(open); }

    void setOpenFolders(@NonNull List<String> ids) {
        open.clear();
        open.addAll(ids);
        adapter.update();
    }

    @NonNull String filter() { return filter.getText().toString(); }
    void setFilter(@NonNull String value) { filter.setText(value); }

    void loaded(@NonNull TreeNode node, @NonNull List<TreeNode> children) {
        node.children.clear();
        node.children.addAll(children);
        adapter.update();
    }

    /** Marks the entries of the current place, and brings the first of them on the screen. */
    void mark(@NonNull Predicate<TreeNode> next) {
        current = next;
        adapter.notifyItemRangeChanged(0, adapter.rows.size(), current);
        // The row that the keys are on stays under them.
        if (filter.length() != 0 || list.hasFocus()) return;
        final int at = currentRow();
        if (at < 0) return;
        int first = layout.findFirstCompletelyVisibleItemPosition(), last = layout.findLastCompletelyVisibleItemPosition();
        if (first < 0 || at < first || at > last) layout.scrollToPositionWithOffset(at, list.getHeight() / 3);
    }

    /** The first row of the current place, or -1. */
    private int currentRow() {
        for (int at = 0; at < adapter.rows.size(); at++) if (current.test(adapter.rows.get(at).node())) return at;
        return -1;
    }

    /**
     * The first arrow key after a touch puts the focus on a row, next to the current one when there is one. From then
     * on the list moves it. False for a key that means nothing here.
     */
    boolean onKey(int key) {
        final int by = key == KeyEvent.KEYCODE_DPAD_UP ? -1 : key == KeyEvent.KEYCODE_DPAD_DOWN ? 1 : 0;
        if (by == 0 || adapter.rows.isEmpty()) return false;
        final int here = currentRow(), last = adapter.rows.size() - 1;
        final int at = Math.max(0, Math.min(last, here < 0 ? layout.findFirstCompletelyVisibleItemPosition() : here + by));
        if (!focusRow(at)) {
            layout.scrollToPosition(at);
            list.post(() -> focusRow(at));
        }
        return true;
    }

    private boolean focusRow(int at) {
        final RecyclerView.ViewHolder row = list.findViewHolderForAdapterPosition(at);
        return row != null && row.itemView.requestFocus();
    }

    private void toggle(TreeNode node) {
        if (!open.remove(node.id)) {
            open.add(node.id);
            if (node.loads && node.children.isEmpty()) listener.onLoad(node);
        }
        adapter.update();
    }

    private boolean menu(TreeNode node, View row) {
        float[] at = touch.on(row);
        listener.onMenu(node, at[0], at[1]);
        return true;
    }

    @DrawableRes
    private static int icon(TreeNode.Kind kind) {
        return switch (kind) {
            case FOLDER -> R.drawable.ic_tree_folder;
            case PROGRAM -> R.drawable.ic_tree_program;
            case SECTION -> R.drawable.ic_tree_section;
            case LIBRARY -> R.drawable.ic_tree_library;
            case IMPORT -> R.drawable.ic_tree_import;
            case FUNCTION -> R.drawable.ic_tree_function;
            case LABEL -> R.drawable.ic_tree_label;
            case NAMESPACE -> R.drawable.ic_tree_namespace;
            case TYPE -> R.drawable.ic_tree_type;
            case STRING -> R.drawable.ic_tree_string;
            case BOOKMARK -> R.drawable.ic_tree_bookmark;
            case CALL_IN -> R.drawable.ic_tree_call_in;
            case CALL_OUT -> R.drawable.ic_tree_call_out;
            case NOTE -> 0;
        };
    }

    private static final class Row extends RecyclerView.ViewHolder {
        final ImageView arrow, icon;
        final TextView title, detail;

        Row(View view) {
            super(view);
            arrow = view.findViewById(R.id.tree_arrow);
            icon = view.findViewById(R.id.tree_icon);
            title = view.findViewById(R.id.tree_title);
            detail = view.findViewById(R.id.tree_detail);
            view.setForeground(ripple(view.getContext()));
        }
    }

    static android.graphics.drawable.Drawable ripple(Context context) {
        TypedValue value = new TypedValue();
        context.getTheme().resolveAttribute(android.R.attr.selectableItemBackground, value, true);
        return androidx.appcompat.content.res.AppCompatResources.getDrawable(context, value.resourceId);
    }

    private final class Rows extends RecyclerView.Adapter<Row> {
        private List<TreeNode.Row> rows = new ArrayList<>();

        @SuppressWarnings("NotifyDataSetChanged")  // A folder can hold every function of the program.
        void update() {
            rows = TreeNode.rows(roots, open, filter.getText().toString());
            notifyDataSetChanged();
        }

        @NonNull
        @Override
        public Row onCreateViewHolder(@NonNull ViewGroup parent, int type) {
            return new Row(LayoutInflater.from(parent.getContext()).inflate(R.layout.item_tree, parent, false));
        }

        @Override
        public void onBindViewHolder(@NonNull Row holder, int position) {
            TreeNode.Row row = rows.get(position);
            TreeNode node = row.node();
            View view = holder.itemView;
            int indent = view.getResources().getDimensionPixelSize(R.dimen.tree_indent);
            view.setPaddingRelative(indent * row.depth(), 0, view.getPaddingEnd(), 0);
            boolean folder = node.children != null && (node.loads || !node.children.isEmpty());
            holder.arrow.setImageResource(!folder ? 0 : row.open() ? R.drawable.ic_arrow_open : R.drawable.ic_arrow_closed);
            int icon = icon(node.kind);
            holder.icon.setImageResource(icon);
            holder.icon.setVisibility(icon == 0 ? View.GONE : View.VISIBLE);
            holder.title.setText(node.title);
            holder.detail.setText(node.detail);
            holder.detail.setVisibility(node.detail.isEmpty() || !hasRoom(holder, indent * row.depth()) ? View.GONE : View.VISIBLE);
            boolean here = current.test(node);
            view.setBackgroundColor(here ? MaterialColors.getColor(view, com.google.android.material.R.attr.colorSecondaryContainer, Color.LTGRAY) : Color.TRANSPARENT);
            view.setSelected(here);
            ViewCompat.setStateDescription(view, folder ? view.getContext().getString(row.open() ? R.string.help_expanded : R.string.help_collapsed) : null);
            // Only the arrow opens an entry that also leads somewhere.
            holder.arrow.setOnClickListener(folder && node.address != TreeNode.NO_ADDRESS ? arrow -> toggle(node) : null);
            holder.arrow.setClickable(folder && node.address != TreeNode.NO_ADDRESS);
            view.setOnClickListener(clicked -> {
                if (node.address == TreeNode.NO_ADDRESS && folder) toggle(node);
                else listener.onOpen(node);
            });
            view.setOnLongClickListener(clicked -> menu(node, clicked));
            view.setOnContextClickListener(clicked -> menu(node, clicked));
            // Right opens a folder and Left closes it. Otherwise these keys lead to the next window.
            view.setOnKeyListener((focused, key, event) -> {
                if (!folder || !event.hasNoModifiers() || key != (row.open() ? KeyEvent.KEYCODE_DPAD_LEFT : KeyEvent.KEYCODE_DPAD_RIGHT)) return false;
                if (event.getAction() == KeyEvent.ACTION_DOWN) toggle(node);
                return true;
            });
        }

        /** In a narrow window the name is worth more than the address after it. */
        private boolean hasRoom(Row holder, int indent) {
            final float icons = 64 * list.getResources().getDisplayMetrics().density;
            final float left = list.getWidth() - indent - icons - holder.detail.getPaint().measureText(holder.detail.getText().toString());
            return list.getWidth() == 0 || left >= 5 * holder.title.getTextSize();
        }

        @Override public int getItemCount() { return rows.size(); }
    }
}
