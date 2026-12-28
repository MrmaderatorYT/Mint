package com.ccs.mint.ui;

import android.annotation.SuppressLint;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.text.style.LeadingMarginSpan;
import android.text.style.StyleSpan;
import android.view.KeyEvent;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.widget.ImageButton;
import android.widget.TextView;

import androidx.annotation.ColorRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;
import com.ccs.mint.ui.components.ToolWindow;
import com.google.android.material.color.MaterialColors;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/** The Listing: the whole program, read in pages as the user scrolls either way. */
final class ListingWindow {
    interface Host {
        /** Runs the work off the screen thread and shows its result, unless the program has changed by then. */
        void read(@NonNull Function<MintSession, Page> work, @NonNull Consumer<Page> show);
        /** The rows around the asked address are on the screen. */
        void onLoaded();
        void onRow(@NonNull ListingRow row);
        void onFollow(@NonNull ListingRow row);
        void onMenu(@NonNull ListingRow row, float x, float y);
    }

    /** Rows in address order. {@code end} is the address after them, and {@code last} says that nothing follows. */
    record Page(List<ListingRow> rows, long end, boolean last) {
        /** True when there is nothing more on the side that the page was read for. */
        boolean isEnd() { return rows.isEmpty() || rows.get(0).kind() == ListingRow.Kind.NOTE; }
    }

    /** What is at the top edge: the rows of an address, how many of them are above the edge, and how far the next one is off it. */
    record Anchor(long address, int row, int offset) {}

    private static final int PAGE = 512;
    /** How many instructions above an address are read with it. */
    private static final int ABOVE = 96;
    /** The next page is read when this many rows are left. */
    private static final int NEAR = 160;
    /** The far end is dropped when there are more rows than this. */
    private static final int MOST = 16_384;
    private static final int ADDRESS_COLUMNS = 10, MARGIN_COLUMNS = 4, BYTES_FROM_COLUMNS = 64;
    private static final String PLATE = "*****************  FUNCTION  *****************";

    final ToolWindow window;
    private final Host host;
    private final Highlighter highlighter;
    private final RecyclerView list;
    private final LinearLayoutManager layout;
    private final TouchPoint touch = new TouchPoint();
    private final Rows adapter = new Rows();
    private final List<ListingRow> rows = new ArrayList<>();
    private final int hereColour, rangeColour;
    private final float columnWidth;
    private ProgramIndex index = ProgramIndex.EMPTY;
    private long end;
    private boolean first, last, reading;
    /** The address whose rows are being read in place of the present ones, or null, and what will be at the top then. */
    @Nullable private Long asked;
    @Nullable private Anchor askedAnchor;
    /** The rows are from before an edit. */
    private boolean stale;
    /** Grows with every new list, so a page that was asked for the old one is not added. */
    private int content;
    private long here = ListingRow.NO_TARGET, rangeStart, rangeEnd;
    private int instructionBytes = 4;
    private final ImageButton bytesButton;
    /** Null follows the width of the window. */
    @Nullable private Boolean showBytes;
    private boolean bytesShown;
    private long clickedAt, clickedAddress;

    ListingWindow(@NonNull ToolWindow window, @NonNull Highlighter highlighter, @NonNull Host host) {
        this.window = window;
        this.host = host;
        this.highlighter = highlighter;
        Context context = window.getContext();
        list = window.findViewById(R.id.list);
        layout = new LinearLayoutManager(context);
        list.setLayoutManager(layout);
        list.setAdapter(adapter);
        list.setItemAnimator(null);
        // Another place fills the whole window again. The rows of the former one serve for it.
        list.getRecycledViewPool().setMaxRecycledViews(0, 64);
        list.setSaveEnabled(false);
        // The keys go to the window itself, which moves the selection.
        list.setFocusable(false);
        list.addOnItemTouchListener(touch);
        hereColour = MaterialColors.getColor(window, com.google.android.material.R.attr.colorSecondaryContainer, Color.LTGRAY);
        rangeColour = (ContextCompat.getColor(context, R.color.syn_address) & 0x00ffffff) | 0x33000000;
        TextView sample = (TextView) LayoutInflater.from(context).inflate(R.layout.item_listing, list, false);
        style(sample);
        columnWidth = sample.getPaint().measureText("0");
        bytesButton = window.addAction(R.drawable.ic_bytes, R.string.window_bytes, view -> setBytes(!areBytesShown()));
        window.setChecked(bytesButton, false);
        list.addOnScrollListener(new RecyclerView.OnScrollListener() {
            @Override public void onScrolled(@NonNull RecyclerView view, int dx, int dy) { more(); }
        });
        list.addOnLayoutChangeListener((view, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            if (right - left != oldRight - oldLeft && bytesShown != areBytesShown()) list.post(this::redraw);
        });
    }

    /** The bytes of an x86 instruction need a wider column than those of an instruction with a fixed size. */
    void setProgram(@NonNull ProgramIndex next, int bytes) {
        index = next;
        instructionBytes = bytes;
    }

    private boolean areBytesShown() {
        return showBytes != null ? showBytes : columns() >= BYTES_FROM_COLUMNS;
    }

    /** What the user has chosen for the bytes, or null as long as the width of the window decides. */
    @Nullable Boolean bytes() { return showBytes; }

    void setBytes(@Nullable Boolean value) {
        showBytes = value;
        redraw();
    }

    @SuppressLint("NotifyDataSetChanged")
    private void redraw() {
        updateBytes();
        adapter.notifyDataSetChanged();
    }

    private void updateBytes() {
        bytesShown = areBytesShown();
        window.setChecked(bytesButton, bytesShown);
    }

    private int columns() { return (int) ((list.getWidth() - 24 * list.getResources().getDisplayMetrics().density) / columnWidth); }

    /** Forgets the rows, for another program or after an edit. */
    void clear() {
        here = ListingRow.NO_TARGET;
        cancel();
        stale = false;
        int count = rows.size();
        rows.clear();
        adapter.notifyItemRangeRemoved(0, count);
    }

    /** The address that was marked last. */
    long address() { return here; }

    /** What is at the top of the window, or null for an empty list. */
    @Nullable
    Anchor anchor() {
        if (asked != null) return askedAnchor;
        int at = layout.findFirstVisibleItemPosition();
        if (at < 0 || at >= rows.size()) return null;
        View view = layout.findViewByPosition(at);
        long address = rows.get(at).address();
        return new Anchor(address, at - ListingRow.indexOf(rows, address), view == null ? 0 : view.getTop());
    }

    private void scrollTo(Anchor anchor) {
        int first = ListingRow.indexOf(rows, anchor.address), at = first + anchor.row;
        boolean same = at < rows.size() && rows.get(at).address() == anchor.address;
        layout.scrollToPositionWithOffset(same ? at : first, anchor.offset);
    }

    /**
     * Marks an address and the range that belongs to it, and brings the address on the screen, or with {@code wanted}
     * the same rows as before. After an edit the rows are read anew, and the window stays where it was.
     */
    void show(long address, long start, long end, boolean anew, @Nullable Anchor wanted) {
        stale |= anew;
        Anchor top = wanted != null ? wanted : stale && here == address ? anchor() : null;
        mark(address, start, end);
        // Its rows are on their way already.
        if (!anew && wanted == null && asked != null && asked == address) return;
        if (!stale && ListingRow.indexOf(rows, top == null ? address : top.address) >= 0) {
            // The user is back before the rows of the other place have come, so they must not take the place of these.
            if (asked != null) cancel();
            if (top != null) scrollTo(top);
            // A window that has just come to the front has no size yet.
            else if (list.getHeight() == 0) list.post(() -> reveal(address));
            else reveal(address);
        } else {
            load(address, top);
        }
    }

    /** Whatever is being read now is not shown any more. */
    private void cancel() {
        ++content;
        reading = false;
        asked = null;
        askedAnchor = null;
    }

    private void mark(long address, long start, long end) {
        here = address;
        rangeStart = start;
        rangeEnd = end;
        adapter.notifyItemRangeChanged(0, rows.size(), rows);
    }

    @Nullable
    ListingRow rowAt(long address) {
        int at = ListingRow.codeIndexOf(rows, address);
        return at < 0 ? null : rows.get(at);
    }

    private void reveal(long address) {
        int at = ListingRow.indexOf(rows, address);
        if (at < 0) return;
        int from = layout.findFirstCompletelyVisibleItemPosition(), to = layout.findLastCompletelyVisibleItemPosition();
        int code = Math.max(at, ListingRow.codeIndexOf(rows, address));
        if (from >= 0 && at >= from && code <= to) return;
        layout.scrollToPositionWithOffset(at, list.getHeight() / 4);
    }

    /** Reads the rows around an address in place of the present ones, or around the ones that were at the top before. */
    private void load(long address, @Nullable Anchor anchor) {
        cancel();
        int request = content;
        reading = true;
        asked = address;
        askedAnchor = anchor;
        ProgramIndex program = index;
        long around = anchor == null ? address : anchor.address;
        host.read(session -> safely(around, () -> {
            long from = session.listingStartBefore(around, ABOVE);
            if (from == around) {
                // Nothing in front, or a DEX file, whose methods are read from their start.
                ProgramFunction function = program.functionAt(around);
                if (function != null && Long.compareUnsigned(around - function.entry(), PAGE) < 0) from = function.entry();
            }
            return page(session, program, from, 2, null);
        }), page -> {
            if (request != content) return;
            cancel();
            stale = false;
            int before = rows.size();
            rows.clear();
            adapter.notifyItemRangeRemoved(0, before);
            rows.addAll(page.rows);
            if (rows.isEmpty()) rows.add(ListingRow.note(address, list.getContext().getString(R.string.listing_no_memory, address)));
            end = page.end;
            last = page.last;
            first = page.isEnd();
            updateBytes();
            adapter.notifyItemRangeInserted(0, rows.size());
            if (anchor != null && ListingRow.indexOf(rows, anchor.address) >= 0) scrollTo(anchor);
            else layout.scrollToPositionWithOffset(nearest(address), list.getHeight() / 4);
            host.onLoaded();
            list.post(this::more);
        });
    }

    /** One side of the list ends with a note where the program could not be read. */
    private Page safely(long at, Supplier<Page> work) {
        try {
            return work.get();
        } catch (RuntimeException e) {
            return new Page(new ArrayList<>(List.of(ListingRow.note(at, list.getContext().getString(R.string.listing_failed, e.getMessage())))), at, true);
        }
    }

    /** The row of the address, or the first one after it when nothing is there. */
    private int nearest(long address) {
        int at = ListingRow.indexOf(rows, address);
        for (int i = 0; at < 0 && i < rows.size(); i++) if (Long.compareUnsigned(rows.get(i).address(), address) >= 0) at = i;
        return Math.max(at, 0);
    }

    /** Reads the next page when the end of the rows is near, on either side. */
    private void more() {
        if (reading || rows.isEmpty()) return;
        if (!last && layout.findLastVisibleItemPosition() > rows.size() - NEAR) {
            long from = end;
            ProgramIndex program = index;
            add(session -> safely(from, () -> page(session, program, from, 1, null)), page -> {
                int at = rows.size();
                rows.addAll(page.rows);
                end = page.end;
                last = page.last;
                adapter.notifyItemRangeInserted(at, page.rows.size());
                drop(0, rows.size() - MOST);
            });
        } else if (!first && layout.findFirstVisibleItemPosition() < NEAR) {
            long to = rows.get(0).address();
            ProgramIndex program = index;
            add(session -> safely(to, () -> {
                long from = session.listingStartBefore(to, PAGE);
                // Nothing in front, or a DEX file, whose methods can be much shorter than a page.
                ProgramFunction function = from == to ? program.previous(to) : null;
                for (int found = 0; function != null && found < PAGE; function = program.previous(from)) {
                    from = function.entry();
                    found += Math.max(1, function.instructions());
                }
                return from == to ? new Page(List.of(), to, true) : page(session, program, from, MOST / PAGE, to);
            }), page -> {
                first = page.isEnd();
                rows.addAll(0, page.rows);
                adapter.notifyItemRangeInserted(0, page.rows.size());
                int extra = rows.size() - MOST;
                if (extra > 0) {
                    // A heading stays with the row that it belongs to.
                    int keep = MOST;
                    while (keep > 0 && rows.get(keep - 1).isHeading()) --keep;
                    end = rows.get(keep - 1).end();
                    last = false;
                    drop(keep, rows.size() - keep);
                }
            });
        }
    }

    private void add(Function<MintSession, Page> work, Consumer<Page> show) {
        reading = true;
        int request = content;
        host.read(work, page -> {
            if (request != content) return;
            reading = false;
            show.accept(page);
            // A page can be shorter than the part of the window that it has to fill.
            if (!page.rows.isEmpty()) list.post(this::more);
        });
    }

    private void drop(int from, int count) {
        if (count <= 0) return;
        // The next row must not lose the headings in front of it.
        while (from == 0 && count > 0 && rows.get(count - 1).isHeading()) --count;
        rows.subList(from, from + count).clear();
        if (from == 0) first = false;
        adapter.notifyItemRangeRemoved(from, count);
    }

    /** The rows between two addresses, for another window that shows a part of the Listing. */
    @NonNull
    static List<ListingRow> rows(@NonNull MintSession session, @NonNull ProgramIndex index, long start, long end) {
        // No instruction is shorter than one byte, so a small block does not need a whole page.
        return page(session, index, start, (int) Math.max(1, Math.min(PAGE, end - start)), MOST, end).rows;
    }

    private static Page page(MintSession session, ProgramIndex index, long from, int pages, @Nullable Long stop) {
        return page(session, index, from, PAGE, pages, stop);
    }

    /** Up to {@code pages} pages of {@code most} rows from an address, or everything in front of {@code stop}. */
    private static Page page(MintSession session, ProgramIndex index, long from, int most, int pages, @Nullable Long stop) {
        long[] address = new long[most], target = new long[most];
        int[] size = new int[most], flow = new int[most];
        String[] text = new String[most], comment = new String[most];
        List<ListingRow> out = new ArrayList<>();
        long next = from;
        for (int left = pages * most; left > 0; ) {
            int got = session.listing(next, most, address, size, flow, target, text, comment);
            int used = 0;
            while (used < got && (stop == null || Long.compareUnsigned(address[used], stop) < 0)) ++used;
            ListingRow.append(out, index, used, address, size, target, text, comment);
            left -= Math.max(1, used);
            long after = used == 0 ? next : address[used - 1] + Math.max(1, size[used - 1]);
            if (used < got) return new Page(out, after, true);
            if (got < most) {
                // The program ends here, or a method of a DEX file.
                ProgramFunction other = index.continues(used == 0 ? next : address[used - 1]);
                if (other == null || stop != null && Long.compareUnsigned(other.entry(), stop) >= 0) return new Page(out, after, true);
                after = other.entry();
            }
            if (Long.compareUnsigned(after, next) <= 0) return new Page(out, after, true);
            next = after;
        }
        return new Page(out, next, false);
    }

    /** The columns of a row are made of spaces, so its letters always have one width. The size and the weight follow the settings. */
    private static void style(TextView row) {
        if (!(row.getContext() instanceof MintActivity styled)) {
            row.setTypeface(Typeface.MONOSPACE);
            return;
        }
        final UiSettings settings = styled.uiSettings();
        row.setTypeface(Typeface.MONOSPACE, settings.codeTypeface().getStyle());
        row.setTextSize(android.util.TypedValue.COMPLEX_UNIT_SP, settings.codeSize());
        row.setLineSpacing(0, settings.lineSpacing());
    }

    private static final class Row extends RecyclerView.ViewHolder {
        final TextView text;

        Row(View view) {
            super(view);
            text = (TextView) view;
            style(text);
            view.setFocusable(false);
            view.setForeground(TreeWindow.ripple(view.getContext()));
        }
    }

    private final class Rows extends RecyclerView.Adapter<Row> {
        @NonNull
        @Override
        public Row onCreateViewHolder(@NonNull ViewGroup parent, int type) {
            return new Row(LayoutInflater.from(parent.getContext()).inflate(R.layout.item_listing, parent, false));
        }

        @Override
        public void onBindViewHolder(@NonNull Row holder, int position, @NonNull List<Object> changes) {
            if (changes.isEmpty()) onBindViewHolder(holder, position);
            else colour(holder, rows.get(position));
        }

        @Override
        public void onBindViewHolder(@NonNull Row holder, int position) {
            ListingRow row = rows.get(position);
            holder.text.setText(describe(row));
            colour(holder, row);
            View view = holder.itemView;
            view.setOnClickListener(clicked -> click(row));
            view.setOnLongClickListener(clicked -> menu(row, clicked));
            view.setOnContextClickListener(clicked -> menu(row, clicked));
        }

        private void colour(Row holder, ListingRow row) {
            boolean marked = row.contains(here);
            boolean inRange = !row.isHeading() && Long.compareUnsigned(row.address(), rangeStart) >= 0 && Long.compareUnsigned(row.address(), rangeEnd) < 0;
            holder.itemView.setBackgroundColor(marked ? hereColour : inRange ? rangeColour : Color.TRANSPARENT);
            holder.itemView.setSelected(marked);
        }

        @Override public int getItemCount() { return rows.size(); }
    }

    /** The arrow keys move the selection from row to row, and Enter follows it. False for a key that means nothing here. */
    boolean onKey(int key) {
        final int page = Math.max(1, layout.findLastCompletelyVisibleItemPosition() - layout.findFirstCompletelyVisibleItemPosition());
        switch (key) {
            case KeyEvent.KEYCODE_DPAD_UP -> step(-1);
            case KeyEvent.KEYCODE_DPAD_DOWN -> step(1);
            case KeyEvent.KEYCODE_PAGE_UP -> step(-page);
            case KeyEvent.KEYCODE_PAGE_DOWN -> step(page);
            case KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER, KeyEvent.KEYCODE_DPAD_CENTER -> {
                final ListingRow row = rowAt(here);
                if (row != null) host.onFollow(row);
            }
            default -> { return false; }
        }
        return true;
    }

    /** Opens the menu of the selected row, as a long touch on it does. */
    void openMenu() {
        final int at = ListingRow.codeIndexOf(rows, here);
        if (at < 0) return;
        final View row = layout.findViewByPosition(at);
        menu(rows.get(at), row == null ? list : row);
    }

    private void step(int by) {
        final int from = ListingRow.codeIndexOf(rows, here), forward = by < 0 ? -1 : 1;
        int found = from, left = Math.abs(by);
        // A heading belongs to the row after it, so the keys pass over it.
        for (int at = from < 0 ? layout.findFirstVisibleItemPosition() : from + forward; at >= 0 && at < rows.size() && left > 0; at += forward) {
            if (rows.get(at).isHeading()) continue;
            found = at;
            left--;
        }
        if (found < 0 || found == from) return;
        final ListingRow row = rows.get(found);
        mark(row.address(), 0, 0);
        layout.scrollToPosition(by < 0 ? ListingRow.indexOf(rows, row.address()) : found);
        host.onRow(row);
    }

    /** The first touch selects the row, and a second one right after it follows the row, as in Ghidra. */
    private void click(ListingRow row) {
        long now = touch.clickTime();
        boolean again = clickedAddress == row.address() && now - clickedAt <= ViewConfiguration.getTapTimeout() + ViewConfiguration.getDoubleTapTimeout();
        clickedAt = again ? 0 : now;
        clickedAddress = row.address();
        mark(row.address(), 0, 0);
        if (again) host.onFollow(row);
        else host.onRow(row);
    }

    private boolean menu(ListingRow row, View view) {
        mark(row.address(), 0, 0);
        host.onRow(row);
        float[] at = touch.on(view);
        host.onMenu(row, at[0], at[1]);
        return true;
    }

    private CharSequence describe(ListingRow row) {
        SpannableStringBuilder out = new SpannableStringBuilder();
        int margin = columns() >= BYTES_FROM_COLUMNS ? ADDRESS_COLUMNS : MARGIN_COLUMNS;
        String indent = " ".repeat(margin);
        int hanging = margin;
        switch (row.kind()) {
            case SECTION -> {
                out.append("// ").append(row.text()).append("  ").append(row.comment());
                paint(out, 0, out.length(), R.color.syn_comment);
                hanging = 3;
            }
            case FUNCTION, LABEL -> {
                if (row.kind() == ListingRow.Kind.FUNCTION) {
                    out.append(indent).append(PLATE.substring(0, Math.min(PLATE.length(), Math.max(0, columns() - margin)))).append('\n');
                    paint(out, 0, out.length(), R.color.syn_comment);
                }
                int start = out.length();
                out.append(indent).append(row.text());
                paint(out, start, out.length(), R.color.syn_call);
                out.setSpan(new StyleSpan(Typeface.BOLD), start, out.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                if (!row.comment().isEmpty()) {
                    start = out.length();
                    out.append("   ").append(row.comment());
                    paint(out, start, out.length(), R.color.syn_comment);
                }
            }
            case CODE -> {
                out.append(String.format(Locale.US, "%08x  ", row.address()));
                paint(out, 0, out.length(), R.color.syn_address);
                if (areBytesShown()) {
                    int start = out.length();
                    out.append(bytes(row.bytes(), instructionBytes)).append("  ");
                    paint(out, start, out.length(), R.color.syn_comment);
                }
                hanging = out.length();
                out.append(row.text());
                highlighter.instruction(out, hanging);
                if (!row.comment().isEmpty()) {
                    int start = out.length();
                    out.append("   ; ").append(row.comment());
                    paint(out, start, out.length(), R.color.syn_comment);
                }
            }
            case NOTE -> {
                out.append(row.text());
                paint(out, 0, out.length(), R.color.syn_comment);
                hanging = 0;
            }
        }
        // A long row goes on under its own text, not under the address, and so do the other lines of a comment.
        final int under = Math.round(Math.max(0, Math.min(hanging, columns() / 2)) * columnWidth);
        for (int from = 0, next; from < out.length(); from = next) {
            next = TextUtils.indexOf(out, '\n', from) + 1;
            if (next == 0) next = out.length();
            final boolean goesOn = from > 0 && row.kind() == ListingRow.Kind.CODE;
            out.setSpan(new LeadingMarginSpan.Standard(goesOn ? under : 0, under), from, next, Spanned.SPAN_INCLUSIVE_EXCLUSIVE);
        }
        return out;
    }

    /** The bytes in a column of a fixed width. A longer row ends with a sign that something is left out. */
    @NonNull
    static String bytes(@NonNull String bytes, int most) {
        int width = most * 3 - 1;
        String shown = bytes.length() <= width ? bytes : bytes.substring(0, width - 1) + "…";
        return shown + " ".repeat(width - shown.length());
    }

    private void paint(SpannableStringBuilder out, int start, int end, @ColorRes int colour) {
        out.setSpan(new ForegroundColorSpan(ContextCompat.getColor(list.getContext(), colour)), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }
}
