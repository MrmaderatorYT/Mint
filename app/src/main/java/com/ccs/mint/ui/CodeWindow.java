package com.ccs.mint.ui;

import android.graphics.Color;
import android.graphics.Rect;
import android.text.Layout;
import android.text.Spannable;
import android.text.Spanned;
import android.text.style.BackgroundColorSpan;
import android.text.style.ClickableSpan;
import android.view.GestureDetector;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewTreeObserver;
import android.widget.HorizontalScrollView;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.annotation.ColorInt;
import androidx.annotation.IdRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.core.content.ContextCompat;

import com.ccs.mint.R;
import com.ccs.mint.ui.components.ToolWindow;
import com.google.android.material.color.MaterialColors;

import java.util.Arrays;
import java.util.BitSet;

/**
 * A window with code or a report. A touch selects a line and the word under it, and a second one right after it
 * follows what is there. The arrow keys move the same caret from line to line and from word to word.
 */
final class CodeWindow {
    interface Listener {
        /** The caret came to a line. */
        void onLine(int line);
        void onMenu(int offset, float x, float y);
    }

    /**
     * How far the text is scrolled, in characters and lines, which mean the same with another font. Then the line and the
     * column of the caret, or a line of -1 without one.
     */
    record Position(float x, float y, int line, int column) {}

    /** The lines of the current address. */
    private static final class Mark extends BackgroundColorSpan {
        Mark(@ColorInt int colour) { super(colour); }
    }

    /** The word that the user has chosen. */
    private static final class Caret extends BackgroundColorSpan {
        Caret(@ColorInt int colour) { super(colour); }
    }

    private static final int NONE = -1;

    final ToolWindow window;
    final TextView text;
    private final ScrollView down;
    private final HorizontalScrollView across;
    @ColorInt private final int markColour, caretColour;
    /** Where each line of the source starts. */
    private int[] starts = {0};
    /** A character of the text, or nothing until the user has chosen one. */
    private int caret = NONE;
    /** The column that the arrow keys keep over shorter lines. */
    private int column;
    /** The first line of the current address, where the arrow keys start without a caret. */
    private int marked = NONE;
    /** The address that the marks and the caret belong to. */
    private long address = NONE;
    @Nullable private Listener listener;

    CodeWindow(@NonNull ToolWindow window, @IdRes int textId) {
        this.window = window;
        text = window.findViewById(R.id.text);
        text.setId(textId);
        down = window.findViewById(R.id.text_scroll);
        down.setSaveEnabled(false);
        across = (HorizontalScrollView) text.getParent();
        // The keys go to the window itself, which moves its caret.
        down.setFocusable(false);
        across.setFocusable(false);
        // The scroller always gives the text the width that it needs. A view that wraps its text
        // would measure all of it again for every mark, which is slow in a long function.
        text.getLayoutParams().width = ViewGroup.LayoutParams.MATCH_PARENT;
        // The same dimmed colour as the addresses, thin enough to read the code through it.
        markColour = (ContextCompat.getColor(window.getContext(), R.color.syn_address) & 0x00ffffff) | 0x33000000;
        // Like the title of the window in use, which is what the keys work on.
        caretColour = MaterialColors.getColor(window, com.google.android.material.R.attr.colorPrimaryContainer, Color.LTGRAY);
    }

    /** Without a listener the text can be selected and copied as usual. */
    @SuppressWarnings("ClickableViewAccessibility")  // A screen reader offers the links of the text by itself.
    void setListener(@Nullable Listener next) {
        listener = next;
        text.setTextIsSelectable(next == null);
        // A text that cannot be selected any more comes back as one that nothing can be marked in.
        if (!(text.getText() instanceof Spannable)) text.setText(text.getText(), TextView.BufferType.SPANNABLE);
        if (next == null) {
            caret = NONE;
            paintCaret();
            text.setOnTouchListener(null);
            text.setOnGenericMotionListener(null);
            return;
        }
        GestureDetector gestures = new GestureDetector(window.getContext(), new GestureDetector.SimpleOnGestureListener() {
            @Override public boolean onDown(@NonNull MotionEvent event) { return true; }

            @Override public boolean onSingleTapUp(@NonNull MotionEvent event) {
                choose(offsetAt(event), next);
                return true;
            }

            @Override public boolean onDoubleTap(@NonNull MotionEvent event) {
                follow(offsetAt(event));
                return true;
            }

            @Override public void onLongPress(@NonNull MotionEvent event) { menu(event); }

            @Override public boolean onContextClick(@NonNull MotionEvent event) {
                menu(event);
                return true;
            }

            private void menu(MotionEvent event) {
                int offset = offsetAt(event);
                choose(offset, next);
                next.onMenu(offset, event.getRawX(), event.getRawY());
            }
        });
        text.setOnTouchListener((view, event) -> gestures.onTouchEvent(event));
        text.setOnGenericMotionListener((view, event) -> gestures.onGenericMotionEvent(event));
    }

    boolean isSelectable() { return listener == null; }

    void show(@NonNull CharSequence content) {
        window.findViewById(R.id.placeholder).setVisibility(View.GONE);
        down.setVisibility(View.VISIBLE);
        text.setText(content, TextView.BufferType.SPANNABLE);
        int count = 1;
        for (int i = 0; i < content.length(); i++) if (content.charAt(i) == '\n') ++count;
        starts = new int[count];
        for (int i = 0, line = 0; i < content.length(); i++) if (content.charAt(i) == '\n') starts[++line] = i + 1;
        caret = marked = NONE;
        column = 0;
        down.scrollTo(0, 0);
        across.scrollTo(0, 0);
    }

    void message(@NonNull CharSequence message, @StringRes int action, @Nullable Runnable run) {
        show("");
        down.setVisibility(View.GONE);
        TreeWindow.placeholder(window, message, action, run);
    }

    // -------------------------------------------------------------------- text

    int lineAt(int offset) {
        int found = Arrays.binarySearch(starts, offset);
        return found >= 0 ? found : -found - 2;
    }

    int lineCount() { return starts.length; }

    @NonNull
    String line(int line) { return text.getText().subSequence(starts[line], end(line)).toString(); }

    private int end(int line) { return line + 1 < starts.length ? starts[line + 1] - 1 : text.length(); }

    /** The word at the offset, or an empty text. */
    @NonNull
    String word(int offset) { return text.getText().subSequence(wordStart(offset), wordEnd(offset)).toString(); }

    /** True when the word at the offset can name a variable or a function: no keyword, and not in a comment. */
    boolean isNameAt(int offset) {
        final int line = lineAt(offset);
        final String before = text.getText().subSequence(starts[line], offset).toString();
        return !before.contains("//") && before.lastIndexOf("/*") <= before.lastIndexOf("*/") && Highlighter.isName(word(offset));
    }

    private int wordStart(int offset) {
        CharSequence all = text.getText();
        int from = offset;
        while (from > 0 && isWord(all.charAt(from - 1))) --from;
        return from;
    }

    private int wordEnd(int offset) {
        CharSequence all = text.getText();
        int to = offset;
        while (to < all.length() && isWord(all.charAt(to))) ++to;
        return to;
    }

    private static boolean isWord(char c) { return c == '_' || Character.isLetterOrDigit(c); }

    private int offsetAt(MotionEvent event) { return text.getOffsetForPosition(event.getX(), event.getY()); }

    /** Goes where the symbol, the constant or the statement at an offset leads. */
    private void follow(int offset) {
        ClickableSpan[] links = ((Spanned) text.getText()).getSpans(offset, offset, ClickableSpan.class);
        if (links.length > 0) links[0].onClick(text);
    }

    // ------------------------------------------------------------------- caret

    /** The character that the user has chosen, or -1. */
    int caret() { return caret; }

    /** The word that the user has chosen, or an empty text. */
    @NonNull String chosenWord() { return caret == NONE ? "" : word(caret); }

    private void choose(int offset, @NonNull Listener next) {
        final int line = lineAt(offset);
        caret = offset;
        column = offset - starts[line];
        paintCaret();
        next.onLine(line);
    }

    private void paintCaret() {
        Spannable content = (Spannable) text.getText();
        for (Caret old : content.getSpans(0, content.length(), Caret.class)) content.removeSpan(old);
        if (caret == NONE) return;
        int from = wordStart(caret), to = wordEnd(caret);
        if (from < to) content.setSpan(new Caret(caretColour), from, to, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
    }

    /** Moves the caret, or scrolls a text without one. False for a key that means nothing here. */
    boolean onKey(int key) {
        if (listener == null) {
            final int row = text.getLineHeight(), page = Math.max(row, down.getHeight() - row);
            switch (key) {
                case KeyEvent.KEYCODE_DPAD_UP -> down.scrollBy(0, -row);
                case KeyEvent.KEYCODE_DPAD_DOWN -> down.scrollBy(0, row);
                case KeyEvent.KEYCODE_PAGE_UP -> down.scrollBy(0, -page);
                case KeyEvent.KEYCODE_PAGE_DOWN -> down.scrollBy(0, page);
                case KeyEvent.KEYCODE_DPAD_LEFT -> across.scrollBy(-row, 0);
                case KeyEvent.KEYCODE_DPAD_RIGHT -> across.scrollBy(row, 0);
                default -> { return false; }
            }
            return true;
        }
        final int page = Math.max(1, down.getHeight() / text.getLineHeight() - 1);
        switch (key) {
            case KeyEvent.KEYCODE_DPAD_UP -> moveLines(-1);
            case KeyEvent.KEYCODE_DPAD_DOWN -> moveLines(1);
            case KeyEvent.KEYCODE_PAGE_UP -> moveLines(-page);
            case KeyEvent.KEYCODE_PAGE_DOWN -> moveLines(page);
            case KeyEvent.KEYCODE_DPAD_LEFT -> moveWord(false);
            case KeyEvent.KEYCODE_DPAD_RIGHT -> moveWord(true);
            case KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER, KeyEvent.KEYCODE_DPAD_CENTER -> { if (caret != NONE) follow(caret); }
            default -> { return false; }
        }
        return true;
    }

    /** Opens the menu of the word with the caret, as a long touch on it does. */
    void openMenu() {
        final Layout layout = text.getLayout();
        if (listener == null || layout == null || !text.isShown()) return;
        if (caret == NONE) moveLines(0);
        else revealCaret();
        if (caret == NONE) return;
        final int[] corner = new int[2];
        text.getLocationOnScreen(corner);
        listener.onMenu(caret, corner[0] + text.getTotalPaddingLeft() + layout.getPrimaryHorizontal(wordStart(caret)),
                corner[1] + text.getTotalPaddingTop() + layout.getLineBottom(layout.getLineForOffset(caret)));
    }

    /** The line where the keys start: that of the caret, of the current address, or the first one on the screen. */
    private int currentLine() {
        if (caret != NONE) return lineAt(caret);
        if (marked != NONE) return marked;
        final Layout layout = text.getLayout();
        return layout == null ? 0 : lineAt(layout.getLineStart(layout.getLineForVertical(down.getScrollY())));
    }

    private void moveLines(int by) {
        final int from = currentLine(), to = Math.max(0, Math.min(starts.length - 1, from + by));
        if (to == from && caret != NONE) return;
        final int kept = column;
        choose(nearestWord(to, Math.min(starts[to] + kept, end(to))), listener);
        column = kept;
        revealCaret();
    }

    /** A character of the word at an offset of a line, or else of the one before it or after it: only a word can be seen. */
    private int nearestWord(int line, int offset) {
        final CharSequence all = text.getText();
        for (int at = Math.min(offset, end(line) - 1); at >= starts[line]; --at) if (isWord(all.charAt(at))) return at;
        for (int at = offset; at < end(line); ++at) if (isWord(all.charAt(at))) return at;
        return offset;
    }

    private void moveWord(boolean forward) {
        final CharSequence all = text.getText();
        int at = caret == NONE ? starts[currentLine()] : forward ? wordEnd(caret) : wordStart(caret);
        if (forward) while (at < all.length() && !isWord(all.charAt(at))) ++at;
        else while (at > 0 && !isWord(all.charAt(at - 1))) --at;
        if (at == (forward ? all.length() : 0)) return;
        choose(forward ? at : wordStart(at), listener);
        revealCaret();
    }

    private void revealCaret() {
        final Layout layout = text.getLayout();
        if (layout == null || caret == NONE) return;
        final int row = layout.getLineForOffset(caret), left = text.getTotalPaddingLeft(), top = text.getTotalPaddingTop();
        text.requestRectangleOnScreen(new Rect(left + (int) layout.getPrimaryHorizontal(wordStart(caret)), top + layout.getLineTop(row),
                left + (int) layout.getPrimaryHorizontal(wordEnd(caret)) + 1, top + layout.getLineBottom(row)), true);
    }

    // ------------------------------------------------------------------- marks

    /**
     * Marks the lines of an address, and brings the first one on the screen when {@code show} asks for it. When the
     * address is another one than before, a caret that is not in its lines belongs to the former and goes away.
     */
    void mark(@NonNull BitSet lines, long next, boolean show) {
        Spannable content = (Spannable) text.getText();
        for (Mark old : content.getSpans(0, content.length(), Mark.class)) content.removeSpan(old);
        for (int line = lines.nextSetBit(0); line >= 0 && line < starts.length; line = lines.nextSetBit(line + 1))
            if (starts[line] < end(line)) content.setSpan(new Mark(markColour), starts[line], end(line), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        int first = lines.nextSetBit(0);
        marked = first < starts.length ? first : NONE;
        if (next != address && caret != NONE && !lines.get(lineAt(caret))) caret = NONE;
        address = next;
        // Again after the marks, because the last colour of a character is the one that is drawn.
        paintCaret();
        if (show && marked != NONE) whenLaidOut(() -> {
            int top = text.getLayout().getLineTop(text.getLayout().getLineForOffset(starts[first]));
            int height = down.getHeight();
            // A line that is already readable stays where it is.
            if (top < down.getScrollY() || top > down.getScrollY() + height - 3 * text.getLineHeight()) down.scrollTo(0, Math.max(0, top - height / 3));
        });
    }

    /** The address of the marks. */
    long address() { return address; }

    @NonNull
    Position position() {
        final int line = caret == NONE ? NONE : lineAt(caret);
        return new Position(across.getScrollX() / columnWidth(), down.getScrollY() / (float) text.getLineHeight(), line, line == NONE ? 0 : caret - starts[line]);
    }

    private float columnWidth() { return text.getPaint().measureText("0"); }

    /** Shows an address as {@link #position} found it. */
    void restore(@NonNull Position position, long shown) {
        address = shown;
        if (listener != null && position.line != NONE && position.line < starts.length) {
            caret = Math.min(starts[position.line] + position.column, end(position.line));
            column = position.column;
            paintCaret();
        }
        whenLaidOut(() -> {
            across.scrollTo(Math.round(position.x * columnWidth()), 0);
            down.scrollTo(0, Math.round(position.y * text.getLineHeight()));
        });
    }

    void scrollToEnd() { whenLaidOut(() -> down.scrollTo(0, text.getHeight())); }

    private void whenLaidOut(Runnable action) {
        CharSequence shown = text.getText();
        text.getViewTreeObserver().addOnPreDrawListener(new ViewTreeObserver.OnPreDrawListener() {
            @Override public boolean onPreDraw() {
                text.getViewTreeObserver().removeOnPreDrawListener(this);
                if (text.getLayout() != null && text.getText() == shown) action.run();
                return true;
            }
        });
        text.invalidate();
    }
}
