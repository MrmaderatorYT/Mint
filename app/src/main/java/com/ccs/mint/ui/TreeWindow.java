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
import androidx.core.view.accessibility.AccessibilityNodeInfoCompat.AccessibilityActionCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.ccs.mint.R;
import com.ccs.mint.ui.components.ToolWindow;
import com.google.android.material.color.MaterialColors;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;

/** A window with a tree or a list, such as the Symbol Tree. A touch opens a folder or goes to the address of an entry. */
final class TreeWindow {
    /** The width of the arrow and the icon with the spaces around them. */
    private static final int ICONS_DP = 74;
    /** The narrowest column for the names, in sizes of the letters of the table. */
    private static final int NAME_LETTERS = 9;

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
    /** The entries whose children are on their way. */
    private final Set<TreeNode> asked = new HashSet<>();
    private final TouchPoint touch = new TouchPoint();
    private List<TreeNode> roots = new ArrayList<>();
    private Predicate<TreeNode> current = node -> false;
    /** The entry of the current place that was marked last. */
    @Nullable private String marked;
    /** The entry that the user chose last with a key or a touch, where the keys go on from. */
    @Nullable private String cursor;
    /** Null unless the window shows a table. */
    @Nullable private TableColumns columns;
    /** The titles of the columns, and which of them the window has room for. */
    @Nullable private Row heading;
    private int rank;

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
        // The keys go to the window itself, which moves the cursor. A row that had them could be gone after the next edit.
        list.setFocusable(false);
        list.addOnItemTouchListener(touch);
        list.addOnLayoutChangeListener((view, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            if (right - left != oldRight - oldLeft) list.post(() -> {
                fitColumns();
                adapter.redraw();
            });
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
        filter.setOnKeyListener((view, key, event) -> {
            if (key != KeyEvent.KEYCODE_ENTER && key != KeyEvent.KEYCODE_NUMPAD_ENTER && key != KeyEvent.KEYCODE_DPAD_DOWN && key != KeyEvent.KEYCODE_ESCAPE) return false;
            if (event.getAction() == KeyEvent.ACTION_DOWN) leaveFilter(key == KeyEvent.KEYCODE_ESCAPE);
            return true;
        });
    }

    /** Makes a table of the window. {@code first} is the title above the names of the entries. */
    void setColumns(@NonNull CharSequence first, @NonNull TableColumns next) {
        columns = next;
        if (heading == null) {
            heading = new Row(LayoutInflater.from(window.getContext()).inflate(R.layout.item_tree, window, false));
            heading.itemView.setBackgroundColor(MaterialColors.getColor(window, com.google.android.material.R.attr.colorSurfaceContainer, Color.LTGRAY));
            heading.itemView.setMinimumHeight(0);
            heading.itemView.setForeground(null);
            heading.icon.setVisibility(View.GONE);
            heading.title.setTextSize(TypedValue.COMPLEX_UNIT_PX, heading.detail.getTextSize());
            heading.title.setTextColor(heading.detail.getTextColors());
            final int space = Math.round(5 * window.getResources().getDisplayMetrics().density);
            heading.itemView.setPaddingRelative(0, space, heading.itemView.getPaddingEnd(), space);
            window.addView(heading.itemView, window.indexOfChild(list));
        }
        heading.title.setText(first);
        fitColumns();
    }

    /** Chooses the columns that the window has room for beside the names. */
    private void fitColumns() {
        if (columns == null || heading == null) return;
        final float room = list.getWidth() - ICONS_DP * list.getResources().getDisplayMetrics().density - NAME_LETTERS * heading.detail.getTextSize();
        // Before the first layout there is no width yet.
        rank = columns.rankFor(list.getWidth() == 0 ? Integer.MAX_VALUE : (int) (room / heading.detail.getPaint().measureText("0")));
        heading.detail.setText(columns.heading(rank));
    }

    /** Goes from the text of the filter on to the first match, or back to the whole tree. */
    private void leaveFilter(boolean clear) {
        if (clear) filter.setText("");
        window.requestFocus();
        int at = filter.length() == 0 ? cursorRow() : -1;
        if (at < 0) do ++at; while (at < adapter.rows.size() && adapter.rows.get(at).open());
        if (at < adapter.rows.size()) moveTo(at);
    }

    /** Replaces the entries. The folders that were open stay open. */
    void show(@NonNull List<TreeNode> next) {
        roots = next;
        asked.clear();
        hideMessage();
        if (columns != null) columns.measure(next);
        if (heading != null) heading.itemView.setVisibility(View.VISIBLE);
        fitColumns();
        adapter.update();
    }

    void message(@NonNull CharSequence text, @StringRes int action, @Nullable Runnable run) {
        roots = new ArrayList<>();
        adapter.update();
        if (heading != null) heading.itemView.setVisibility(View.GONE);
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
    boolean isOpen(@NonNull String id) { return open.contains(id); }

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
        final int at = currentRow();
        final String now = at < 0 ? null : adapter.rows.get(at).node().id;
        // The user has gone on in another window, so the keys do not go on from the old entry.
        if (!Objects.equals(now, marked) && !Objects.equals(now, cursor)) cursor = null;
        marked = now;
        adapter.redraw();
        if (at < 0 || filter.length() != 0) return;
        int first = layout.findFirstCompletelyVisibleItemPosition(), last = layout.findLastCompletelyVisibleItemPosition();
        if (first < 0 || at < first || at > last) layout.scrollToPositionWithOffset(at, list.getHeight() / 3);
    }

    /** The row of the current place, or -1. An entry can be in several folders, and then it is the one that the user chose. */
    private int currentRow() {
        int found = -1;
        for (int at = 0; at < adapter.rows.size(); at++) {
            final TreeNode node = adapter.rows.get(at).node();
            if (!current.test(node)) continue;
            if (node.id.equals(cursor)) return at;
            if (found < 0) found = at;
        }
        return found;
    }

    private int cursorRow() {
        for (int at = 0; cursor != null && at < adapter.rows.size(); at++) if (adapter.rows.get(at).node().id.equals(cursor)) return at;
        return currentRow();
    }

    private void moveTo(int at) {
        final int to = Math.max(0, Math.min(adapter.rows.size() - 1, at));
        cursor = adapter.rows.get(to).node().id;
        adapter.redraw();
        layout.scrollToPosition(to);
    }

    /**
     * Up and Down go from row to row. Right opens a folder and then goes to its first entry, Left goes back to the
     * folder and closes it, and Enter does the same as a touch. False for a key that means nothing here.
     */
    boolean onKey(int key) {
        final List<TreeNode.Row> rows = adapter.rows;
        if (rows.isEmpty()) return false;
        final int first = Math.max(0, layout.findFirstCompletelyVisibleItemPosition()), here = cursorRow();
        final int page = Math.max(1, layout.findLastCompletelyVisibleItemPosition() - first);
        final TreeNode.Row row = here < 0 ? null : rows.get(here);
        switch (key) {
            case KeyEvent.KEYCODE_DPAD_UP -> moveTo(here < 0 ? first : here - 1);
            case KeyEvent.KEYCODE_DPAD_DOWN -> moveTo(here < 0 ? first : here + 1);
            case KeyEvent.KEYCODE_PAGE_UP -> moveTo(here < 0 ? first : here - page);
            case KeyEvent.KEYCODE_PAGE_DOWN -> moveTo(here < 0 ? first : here + page);
            case KeyEvent.KEYCODE_DPAD_RIGHT -> {
                if (row == null) break;
                if (row.node().isFolder() && !row.open()) toggle(row.node());
                else if (here + 1 < rows.size() && rows.get(here + 1).depth() > row.depth()) moveTo(here + 1);
            }
            case KeyEvent.KEYCODE_DPAD_LEFT -> {
                if (row == null) break;
                int parent = here - 1;
                while (parent >= 0 && rows.get(parent).depth() >= row.depth()) --parent;
                // With a filter every folder of a match stays open.
                if (row.open() && filter.length() == 0) toggle(row.node());
                else if (parent >= 0) moveTo(parent);
            }
            case KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER, KeyEvent.KEYCODE_DPAD_CENTER -> { if (row != null) choose(row.node()); }
            default -> { return false; }
        }
        return true;
    }

    /** Opens the menu of the entry that the keys are at, as a long touch on it does. */
    void openMenu() {
        final int at = cursorRow();
        if (at < 0) return;
        final View row = layout.findViewByPosition(at);
        menu(adapter.rows.get(at).node(), row == null ? list : row);
    }

    /** The keys go on from an entry that the user chose, also when the filter had them before. */
    private void take(TreeNode node) {
        cursor = node.id;
        if (!window.isFocused()) window.requestFocus();
    }

    /** What a touch on a row does. An entry with an address leads there, and only its arrow opens it. */
    private void choose(TreeNode node) {
        take(node);
        if (node.address == TreeNode.NO_ADDRESS && node.isFolder()) toggle(node);
        else listener.onOpen(node);
    }

    private void toggle(TreeNode node) {
        take(node);
        if (!open.remove(node.id)) open.add(node.id);
        adapter.update();
    }

    private boolean menu(TreeNode node, View row) {
        take(node);
        float[] at = touch.on(row);
        listener.onMenu(node, at[0], at[1]);
        return true;
    }

    @DrawableRes
    private static int icon(TreeNode.Kind kind) {
        return switch (kind) {
            case FOLDER -> R.drawable.ic_tree_folder;
            case PROGRAM -> R.drawable.ic_tree_program;
            case BLOCK -> R.drawable.ic_memory;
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
            case POINTER -> R.drawable.ic_tree_pointer;
            case WRITE, NOTE -> 0;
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
            view.setFocusable(false);
            arrow.setFocusable(false);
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
            // A folder can be open before its entries are known, also after an edit has made all of them anew.
            for (TreeNode.Row row : rows) if (row.open() && row.node().loads && row.node().children.isEmpty() && asked.add(row.node())) listener.onLoad(row.node());
        }

        /** The entries are the same, and only their marks are not. */
        void redraw() { notifyItemRangeChanged(0, rows.size(), current); }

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
            // All of the space in front of the icon belongs to the arrow, because the arrow alone is hard to touch.
            int indent = view.getResources().getDimensionPixelSize(R.dimen.tree_indent) * row.depth();
            ViewGroup.LayoutParams place = holder.arrow.getLayoutParams();
            place.width = indent + view.getResources().getDimensionPixelSize(R.dimen.tree_arrow);
            holder.arrow.setLayoutParams(place);
            holder.arrow.setPaddingRelative(indent, 0, 0, 0);
            boolean folder = node.isFolder();
            holder.arrow.setImageResource(!folder ? 0 : row.open() ? R.drawable.ic_arrow_open : R.drawable.ic_arrow_closed);
            int icon = icon(node.kind);
            holder.icon.setImageResource(icon);
            // An entry without a picture leaves its place free, so that its name stays under the others. A note needs the room.
            holder.icon.setVisibility(icon != 0 ? View.VISIBLE : node.kind == TreeNode.Kind.NOTE ? View.GONE : View.INVISIBLE);
            holder.title.setText(node.title);
            // A note is a sentence, and nothing else tells what it says.
            holder.title.setMaxLines(node.kind == TreeNode.Kind.NOTE ? Integer.MAX_VALUE : 1);
            holder.detail.setText(columns == null ? node.detail : columns.row(node, rank));
            // The heading of a table has made sure of the room.
            holder.detail.setVisibility(node.detail.isEmpty() || columns == null && !hasRoom(holder, indent) ? View.GONE : View.VISIBLE);
            view.setContentDescription(columns == null ? null : columns.describe(node));
            boolean here = current.test(node);
            // As with the focus of a button, a touch needs no sign of where the keys are.
            boolean chosen = node.id.equals(cursor) && !list.isInTouchMode();
            view.setBackgroundColor(chosen ? MaterialColors.getColor(view, com.google.android.material.R.attr.colorPrimaryContainer, Color.LTGRAY)
                    : here ? MaterialColors.getColor(view, com.google.android.material.R.attr.colorSecondaryContainer, Color.LTGRAY) : Color.TRANSPARENT);
            view.setSelected(here);
            // Only the arrow opens an entry that also leads somewhere.
            holder.arrow.setOnClickListener(folder && node.address != TreeNode.NO_ADDRESS ? arrow -> toggle(node) : null);
            holder.arrow.setClickable(folder && node.address != TreeNode.NO_ADDRESS);
            view.setOnClickListener(clicked -> choose(node));
            view.setOnLongClickListener(clicked -> menu(node, clicked));
            view.setOnContextClickListener(clicked -> menu(node, clicked));
            ViewCompat.setStateDescription(view, folder ? view.getContext().getString(row.open() ? R.string.help_expanded : R.string.help_collapsed) : null);
            offer(view, AccessibilityActionCompat.ACTION_EXPAND, folder && !row.open(), node);
            offer(view, AccessibilityActionCompat.ACTION_COLLAPSE, folder && row.open(), node);
        }

        /** A screen reader cannot tell the arrow from the rest of the row, so it gets an action for it. */
        private void offer(View view, AccessibilityActionCompat action, boolean available, TreeNode node) {
            ViewCompat.replaceAccessibilityAction(view, action, null, !available ? null : (row, arguments) -> {
                toggle(node);
                return true;
            });
        }

        /** In a narrow window the name is worth more than the address after it. */
        private boolean hasRoom(Row holder, int indent) {
            final float icons = (ICONS_DP - 10) * list.getResources().getDisplayMetrics().density;
            final float left = list.getWidth() - indent - icons - holder.detail.getPaint().measureText(holder.detail.getText().toString());
            return list.getWidth() == 0 || left >= 5 * holder.title.getTextSize();
        }

        @Override public int getItemCount() { return rows.size(); }
    }
}
