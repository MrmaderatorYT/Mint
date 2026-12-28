package com.ccs.mint.ui;

import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.LeadingMarginSpan;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.annotation.ArrayRes;
import androidx.annotation.StyleRes;
import androidx.core.view.ViewCompat;
import androidx.core.content.ContextCompat;

import com.ccs.mint.R;
import com.google.android.material.bottomsheet.BottomSheetBehavior;
import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** In-app guide. Mock displays are explanatory text, not captured app data. */
final class WorkspaceHelp {
    static final int[][] GROUPS = {
            {0, 20, 21, 22, 23, 24, 19}, {1, 2, 3, 4, 5, 6, 7, 8, 9},
            {10, 11, 12, 13, 14}, {15, 16, 17, 18}
    };
    private static final int[] GROUP_TITLES = {
            R.string.help_group_start, R.string.help_group_views,
            R.string.help_group_tools, R.string.help_group_advanced
    };
    /** What a person who comes from Ghidra finds under which name. */
    private static final int FROM_GHIDRA = 20;
    /** The topics for the look with the windows of Ghidra: the same ones, and those from {@link #FROM_GHIDRA} on. */
    static final int[][] GHIDRA_GROUPS = {
            {0, 25, 24, FROM_GHIDRA, 19}, {1, 21, 2, 4, 5, 3, 6, 23, 7, 8, 15, 22, 9},
            {10, 11, 12, 13, 14}, {16, 17, 18}
    };
    /** The topic that explains each window of that look, by the numbers of {@link Pane}. */
    static final int[] WINDOW_TOPICS = {1, 2, 3, 4, 5, 6, 7, 8, 9, 21, 15, 22, 23};
    /** What a line of a text starts with when it is a heading, and when it is an entry of a list. */
    private static final String HEADING = "# ", ENTRY = "• ";

    /** The help of one look: its topics by group, and the lists with their texts. */
    private record Book(int[][] groups, int[] titles, @ArrayRes int topics, @ArrayRes int bodies,
                        @ArrayRes int examples, @ArrayRes int explanations, Set<Integer> keys, int widthDp) {}

    private static final Book TABS = new Book(GROUPS, GROUP_TITLES, R.array.help_topics, R.array.help_bodies,
            R.array.help_examples, R.array.help_explanations, Set.of(), 0);
    /** Lines across a whole tablet are hard to read, and some examples of this look list actions with their keys. */
    private static final Book GHIDRA = new Book(GHIDRA_GROUPS, new int[]{
            R.string.help_group_start, R.string.ghidra_help_group_views,
            R.string.ghidra_help_group_tools, R.string.ghidra_help_group_advanced},
            R.array.ghidra_help_topics, R.array.ghidra_help_bodies, R.array.ghidra_help_examples,
            R.array.ghidra_help_explanations, Set.of(10, 11, 12, 14, FROM_GHIDRA), 640);

    private WorkspaceHelp() {}

    private static Book book(Context context) {
        return WorkspaceLook.of(context) == WorkspaceLook.GHIDRA ? GHIDRA : TABS;
    }

    static void show(Context context) {
        show(context, -1);
    }

    static void showViews(Context context) {
        show(context, 1);
    }

    static void showGhidra(Context context) {
        showAnswer(context, GHIDRA, FROM_GHIDRA);
    }

    /** Explains a window of the look with the windows of Ghidra: what it is, what it is for and how to read it. */
    static void showWindow(Context context, int pane) {
        showAnswer(context, GHIDRA, WINDOW_TOPICS[pane]);
    }

    private static void show(Context context, int expandedGroup) {
        final Book book = book(context);
        String[] topics = context.getResources().getStringArray(book.topics);
        final BottomSheetDialog sheet = new BottomSheetDialog(context);
        ScrollView scroll = new ScrollView(context);
        LinearLayout content = column(context);
        int pad = dp(context, 16);
        content.setPadding(pad, pad, pad, pad);
        TextView title = new TextView(context);
        title.setText(R.string.help_title);
        title.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_HeadlineSmall);
        content.addView(title);
        try {
            String version = context.getPackageManager().getPackageInfo(context.getPackageName(), 0).versionName;
            if (version != null && !version.isEmpty()) {
                TextView build = new TextView(context);
                build.setText(context.getString(R.string.app_name) + " " + version);
                build.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium);
                content.addView(build);
            }
        } catch (PackageManager.NameNotFoundException ignored) {
            // Keep the reference available even when package metadata is unavailable.
        }
        List<LinearLayout> sections = new ArrayList<>();
        List<MaterialButton> headings = new ArrayList<>();
        for (int group = 0; group < book.groups.length; ++group) {
            boolean expanded = group == expandedGroup;
            LinearLayout items = column(context);
            items.setVisibility(expanded ? View.VISIBLE : View.GONE);
            sections.add(items);
            String label = context.getString(book.titles[group]);
            MaterialButton heading = new MaterialButton(context, null,
                    com.google.android.material.R.attr.materialButtonOutlinedStyle);
            heading.setText(label + (expanded ? "  ▴" : "  ▾"));
            heading.setSingleLine(false);
            heading.setAllCaps(false);
            heading.setContentDescription(label);
            ViewCompat.setStateDescription(heading,
                    context.getString(expanded ? R.string.help_expanded : R.string.help_collapsed));
            headings.add(heading);
            heading.setOnClickListener(view -> {
                boolean expand = items.getVisibility() != View.VISIBLE;
                for (int index = 0; index < sections.size(); ++index) {
                    sections.get(index).setVisibility(View.GONE);
                    headings.get(index).setText(context.getString(book.titles[index]) + "  ▾");
                    ViewCompat.setStateDescription(headings.get(index), context.getString(R.string.help_collapsed));
                }
                if (expand) {
                    items.setVisibility(View.VISIBLE);
                    heading.setText(label + "  ▴");
                    ViewCompat.setStateDescription(heading, context.getString(R.string.help_expanded));
                }
            });
            content.addView(heading, fullWidth());
            for (int topic : book.groups[group]) {
                MaterialButton button = new MaterialButton(new android.view.ContextThemeWrapper(context,
                        com.google.android.material.R.style.Widget_Material3_Button_TextButton));
                button.setText(topics[topic]);
                button.setAllCaps(false);
                button.setSingleLine(false);
                button.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
                button.setOnClickListener(view -> showAnswer(context, book, topic));
                items.addView(button, fullWidth());
            }
            content.addView(items);
        }
        scroll.addView(content);
        sheet.setContentView(scroll);
        sheet.getBehavior().setState(BottomSheetBehavior.STATE_EXPANDED);
        sheet.show();
    }

    private static void showAnswer(Context context, Book book, int topic) {
        String[] titles = context.getResources().getStringArray(book.topics);
        String[] bodies = context.getResources().getStringArray(book.bodies);
        String[] examples = context.getResources().getStringArray(book.examples);
        String[] explanations = context.getResources().getStringArray(book.explanations);
        ScrollView scroll = new ScrollView(context);
        LinearLayout content = column(context);
        int pad = dp(context, 20);
        content.setPadding(pad, dp(context, bodies[topic].startsWith(HEADING) ? 12 : 0), pad, pad);
        addText(content, bodies[topic], book.widthDp);

        // A small native mock display makes the example visually distinct from
        // actual analysis; it does not contain a screenshot or project data.
        MaterialCardView card = new MaterialCardView(context);
        card.setRadius(dp(context, 12));
        card.setCardElevation(0);
        card.setStrokeWidth(dp(context, 1));
        card.setStrokeColor(MaterialColors.getColor(card, com.google.android.material.R.attr.colorOutlineVariant, Color.GRAY));
        card.setCardBackgroundColor(MaterialColors.getColor(card, com.google.android.material.R.attr.colorSurface, Color.WHITE));
        LinearLayout example = column(context);
        example.setPadding(pad, dp(context, 12), pad, dp(context, 12));
        TextView label = new TextView(context);
        label.setText(book.keys.contains(topic) ? R.string.ghidra_help_keys_label : R.string.help_example_label);
        label.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge);
        label.setTextColor(MaterialColors.getColor(label, androidx.appcompat.R.attr.colorPrimary, Color.GREEN));
        example.addView(label, fullWidth());
        HorizontalScrollView horizontal = new HorizontalScrollView(context);
        TextView mock = new TextView(context);
        mock.setTypeface(Typeface.MONOSPACE);
        mock.setTextSize(13);
        mock.setPadding(0, dp(context, 8), 0, 0);
        mock.setTextColor(MaterialColors.getColor(mock, com.google.android.material.R.attr.colorOnSurface, Color.BLACK));
        mock.setText(highlightExample(context, topic, examples[topic]));
        horizontal.addView(mock);
        example.addView(horizontal, fullWidth());
        card.addView(example);
        LinearLayout.LayoutParams cardParams = fullWidth();
        cardParams.setMargins(0, dp(context, 16), 0, dp(context, 12));
        content.addView(card, cardParams);
        TextView legend = new TextView(context);
        legend.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium);
        legend.setText(explanations[topic]);
        if (book.widthDp != 0) legend.setMaxWidth(dp(context, book.widthDp));
        content.addView(legend, fullWidth());
        scroll.addView(content);
        MaterialAlertDialogBuilder dialog = new MaterialAlertDialogBuilder(context).setTitle(titles[topic]).setView(scroll)
                .setPositiveButton(R.string.help_close, null);
        // A window opens its topic without the list of all topics, so there has to be a way to it.
        if (book == GHIDRA) dialog.setNeutralButton(R.string.ghidra_help_all_topics, (closed, which) -> show(context));
        dialog.show();
    }

    /** One view for each heading and for the text up to the next one, so that a screen reader can jump between them. */
    private static void addText(LinearLayout content, String text, int widthDp) {
        Context context = content.getContext();
        TextView sample = new TextView(context);
        sample.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge);
        int dot = Math.round(sample.getPaint().measureText(ENTRY));
        SpannableStringBuilder paragraphs = new SpannableStringBuilder();
        for (String line : (text + "\n" + HEADING).split("\n", -1)) {
            if (!line.startsWith(HEADING)) {
                int start = paragraphs.length();
                paragraphs.append(line).append('\n');
                // The lines of a list entry stay to the right of its dot.
                if (line.startsWith(ENTRY)) paragraphs.setSpan(new LeadingMarginSpan.Standard(0, dot), start, paragraphs.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                continue;
            }
            int end = paragraphs.length();
            while (end > 0 && paragraphs.charAt(end - 1) == '\n') --end;
            if (end > 0) addParagraph(content, paragraphs.delete(end, paragraphs.length()), com.google.android.material.R.style.TextAppearance_Material3_BodyLarge, widthDp);
            paragraphs = new SpannableStringBuilder();
            if (line.length() == HEADING.length()) continue;
            TextView heading = addParagraph(content, line.substring(HEADING.length()), com.google.android.material.R.style.TextAppearance_Material3_TitleMedium, widthDp);
            heading.setTextColor(MaterialColors.getColor(heading, androidx.appcompat.R.attr.colorPrimary, Color.GREEN));
            heading.setPadding(0, dp(context, content.getChildCount() == 1 ? 0 : 14), 0, dp(context, 2));
            ViewCompat.setAccessibilityHeading(heading, true);
        }
    }

    private static TextView addParagraph(LinearLayout content, CharSequence text, @StyleRes int appearance, int widthDp) {
        TextView view = new TextView(content.getContext());
        view.setTextAppearance(appearance);
        view.setText(text);
        if (widthDp != 0) view.setMaxWidth(dp(content.getContext(), widthDp));
        content.addView(view, fullWidth());
        return view;
    }

    /** Highlight illustrative code using the same theme roles as the workspace. */
    private static CharSequence highlightExample(Context context, int topic, String source) {
        Highlighter highlighter = new Highlighter(context);
        if (topic == 2) { // Disassembly examples include a machine-byte column.
            Pattern listing = Pattern.compile("^(\\S+)(\\s+)((?:[0-9a-fA-F]{2}\\s+)+)(.*)$");
            SpannableStringBuilder output = new SpannableStringBuilder();
            String[] lines = source.split("\\n", -1);
            for (int i = 0; i < lines.length; ++i) {
                if (i != 0) output.append('\n');
                Matcher match = listing.matcher(lines[i]);
                if (!match.matches()) { output.append(highlighter.code(lines[i])); continue; }
                SpannableStringBuilder row = new SpannableStringBuilder(
                        highlighter.assembly(match.group(1) + match.group(2) + match.group(4), null));
                row.insert(match.group(1).length() + match.group(2).length(), match.group(3));
                output.append(row);
            }
            return output;
        }
        SpannableStringBuilder output = new SpannableStringBuilder(highlighter.code(source));
        // Code highlighting colours types, literals and keywords. Add register
        // and IR operation roles to the schematic examples without altering data.
        Matcher registers = Pattern.compile("\\b(?:[xwr](?:[0-9]|[12][0-9]|30)|sp|lr|pc)\\b", Pattern.CASE_INSENSITIVE).matcher(source);
        int registerColor = ContextCompat.getColor(context, R.color.syn_register);
        while (registers.find()) output.setSpan(new ForegroundColorSpan(registerColor),
                registers.start(), registers.end(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        if (topic == 3) {
            Matcher operations = Pattern.compile("\\b(?:block|copy|load|store|branch|cbranch|intrinsic|phi|shl|add|zext)\\b").matcher(source);
            int operationColor = ContextCompat.getColor(context, R.color.syn_mnemonic);
            while (operations.find()) output.setSpan(new ForegroundColorSpan(operationColor),
                    operations.start(), operations.end(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        return output;
    }

    private static LinearLayout column(Context context) {
        LinearLayout result = new LinearLayout(context);
        result.setOrientation(LinearLayout.VERTICAL);
        return result;
    }
    private static LinearLayout.LayoutParams fullWidth() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }
    private static int dp(Context context, int value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }
}
