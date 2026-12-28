package com.ccs.mint.ui;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.text.Editable;
import android.text.format.DateFormat;
import android.text.format.DateUtils;
import android.text.format.Formatter;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.DrawableRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.widget.PopupMenu;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.lifecycle.Lifecycle;
import androidx.recyclerview.widget.ConcatAdapter;
import androidx.recyclerview.widget.DiffUtil;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.ListAdapter;
import androidx.recyclerview.widget.RecyclerView;

import com.ccs.mint.R;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.textfield.TextInputLayout;

import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The projects in the start window, with the search, the order and everything that can be done with one of them. */
final class ProjectsPage {
    private static final String ORDER = "projects_order", QUERY = "projectsQuery";

    private final WelcomeActivity activity;
    private final ExecutorService reader = Executors.newSingleThreadExecutor();
    private final Rows rows = new Rows();
    private final LinearProgressIndicator progress;
    private final TextInputLayout queryBox;
    private final EditText query;
    private final TextView place;
    private final View list, access, empty;
    private ProjectList.Order order;
    /** Null until the projects were read the first time. */
    @Nullable private List<ProjectList.Entry> entries;
    private boolean reading, outdated;
    /** How many things run that the user has to wait for. */
    private int running;
    /** A workspace starts, and a second touch would start another one. */
    private boolean leaving;

    ProjectsPage(WelcomeActivity activity, @Nullable Bundle state) {
        this.activity = activity;
        progress = activity.findViewById(R.id.projects_progress);
        queryBox = activity.findViewById(R.id.projects_query_box);
        query = activity.findViewById(R.id.projects_query);
        place = activity.findViewById(R.id.projects_place);
        list = activity.findViewById(R.id.projects_list);
        access = activity.findViewById(R.id.projects_access);
        empty = activity.findViewById(R.id.projects_empty);
        order = savedOrder();

        final RecyclerView view = activity.findViewById(R.id.projects_list);
        view.setLayoutManager(new LinearLayoutManager(activity));
        view.setAdapter(new ConcatAdapter(rows, new Hint()));
        activity.findViewById(R.id.projects_search).setOnClickListener(button -> showQuery(queryBox.getVisibility() != View.VISIBLE));
        activity.findViewById(R.id.projects_sort).setOnClickListener(this::chooseOrder);
        activity.findViewById(R.id.projects_allow).setOnClickListener(button -> activity.askForFolder());
        queryBox.setEndIconOnClickListener(button -> showQuery(false));
        query.addTextChangedListener(new AfterChange() {
            @Override public void afterTextChanged(Editable text) { show(); }
        });
        if (state != null && state.getBoolean(QUERY)) queryBox.setVisibility(View.VISIBLE);
        Projects.changes().observe(activity, change -> read());
    }

    void save(Bundle state) { state.putBoolean(QUERY, isSearching()); }

    void close() { reader.shutdownNow(); }

    /** The start window is in front again. */
    void resume() { leaving = false; }

    // ----------------------------------------------------------------- the list

    /** Reads the projects again behind the screen. Files can come and go while another app is in front. */
    void read() {
        outdated = true;
        if (reading) return;
        reading = true;
        outdated = false;
        if (entries == null) busy(1);
        reader.execute(() -> {
            List<ProjectList.Entry> found = null;
            try { found = Projects.list(activity); }
            catch (IOException | RuntimeException unreadable) { /* Without its private storage Mint cannot open anything either. */ }
            final List<ProjectList.Entry> projects = found == null ? new ArrayList<>() : found;
            activity.runOnUiThread(() -> {
                reading = false;
                if (activity.isDestroyed()) return;
                if (entries == null) busy(-1);
                entries = projects;
                show();
                if (outdated) read();
                else Projects.saveLeftovers(activity, projects);
            });
        });
    }

    private void show() {
        if (entries == null) return;
        final boolean allowed = Projects.allowed(activity), searching = isSearching() && query.length() > 0;
        final List<Row> shown = new ArrayList<>();
        for (ProjectList.Entry entry : ProjectList.arranged(entries, searching ? query.getText().toString() : "", order, language()))
            shown.add(new Row(entry, details(entry), mark(entry, allowed), Projects.failure(entry.id), icon(entry)));
        rows.submitList(shown);
        place.setText(activity.getString(allowed ? R.string.projects_place : R.string.projects_place_private, entries.size()));
        access.setVisibility(allowed ? View.GONE : View.VISIBLE);
        activity.findViewById(R.id.projects_search).setEnabled(!entries.isEmpty() || isSearching());
        activity.findViewById(R.id.projects_sort).setEnabled(entries.size() > 1);

        list.setVisibility(shown.isEmpty() ? View.GONE : View.VISIBLE);
        empty.setVisibility(shown.isEmpty() ? View.VISIBLE : View.GONE);
        final int introduction = searching ? View.GONE : View.VISIBLE;
        for (int part : new int[]{R.id.projects_empty_picture, R.id.projects_empty_title, R.id.projects_empty_learn})
            activity.findViewById(part).setVisibility(introduction);
        activity.findViewById(R.id.projects_empty_hint).setVisibility(allowed ? introduction : View.GONE);
        ((TextView) activity.findViewById(R.id.projects_empty_text)).setText(searching
                ? activity.getString(R.string.projects_none_found, query.getText()) : activity.getString(R.string.projects_empty));
    }

    /** The format, the processor, the size and the time, as far as they are known. */
    private String details(ProjectList.Entry entry) {
        final List<String> parts = new ArrayList<>();
        final String format = entry.facts.format();
        if (!format.isEmpty()) parts.add(format.equals("raw") ? activity.getString(R.string.project_raw) : format);
        if (!entry.facts.architecture().isEmpty()) parts.add(entry.facts.architecture());
        parts.add(Formatter.formatShortFileSize(activity, entry.size));
        if (entry.time > 0) parts.add(time(entry.time));
        // A narrow row breaks only between two of them.
        return String.join("\u00a0· ", parts).replaceAll("(?<!·) ", "\u00a0");
    }

    private String time(long time) {
        final Date date = new Date(time);
        final String clock = DateFormat.getTimeFormat(activity).format(date);
        if (DateUtils.isToday(time)) return activity.getString(R.string.project_today, clock);
        if (DateUtils.isToday(time + DateUtils.DAY_IN_MILLIS)) return activity.getString(R.string.project_yesterday, clock);
        final Calendar then = Calendar.getInstance(), now = Calendar.getInstance();
        then.setTime(date);
        final boolean thisYear = then.get(Calendar.YEAR) == now.get(Calendar.YEAR);
        return new SimpleDateFormat(DateFormat.getBestDateTimePattern(language(), thisYear ? "dMMM" : "dMMMy"), language()).format(date);
    }

    @Nullable private String mark(ProjectList.Entry entry, boolean allowed) {
        final int mark = Projects.isSaving(entry.id) ? R.string.project_saving
                : !entry.readable ? R.string.project_unreadable
                : entry.open ? R.string.project_in_use
                : entry.state == ProjectFiles.State.REPLACED ? R.string.project_replaced
                : entry.id == null || !entry.started ? R.string.project_not_opened
                : allowed && entry.file == null ? R.string.project_no_file
                : entry.analyzed ? R.string.project_analyzed : 0;
        return mark == 0 ? null : activity.getString(mark);
    }

    @DrawableRes private static int icon(ProjectList.Entry entry) {
        return !entry.readable ? R.drawable.ic_warning : entry.open ? R.drawable.ic_play : entry.id == null ? R.drawable.ic_project_file
                : entry.facts.format().equals("raw") ? R.drawable.ic_bytes : R.drawable.ic_tree_program;
    }

    private Locale language() { return activity.getResources().getConfiguration().getLocales().get(0); }

    // ------------------------------------------------------------- search, order

    boolean isSearching() { return queryBox.getVisibility() == View.VISIBLE; }

    void showQuery(boolean shown) {
        queryBox.setVisibility(shown ? View.VISIBLE : View.GONE);
        activity.searchChanged();
        final var keyboard = WindowCompat.getInsetsController(activity.getWindow(), query);
        if (shown) {
            query.requestFocus();
            keyboard.show(WindowInsetsCompat.Type.ime());
        } else {
            keyboard.hide(WindowInsetsCompat.Type.ime());
            query.setText("");
        }
        show();
    }

    private void chooseOrder(View button) {
        final PopupMenu menu = new PopupMenu(activity, button, Gravity.END);
        for (ProjectList.Order choice : ProjectList.Order.values()) {
            final int label = switch (choice) {
                case RECENT -> R.string.projects_sort_recent;
                case NAME -> R.string.projects_sort_name;
                case SIZE -> R.string.projects_sort_size;
            };
            menu.getMenu().add(1, choice.ordinal(), choice.ordinal(), label).setChecked(choice == order);
        }
        menu.getMenu().setGroupCheckable(1, true, true);
        menu.setOnMenuItemClickListener(item -> {
            order = ProjectList.Order.values()[item.getItemId()];
            settings().edit().putString(ORDER, order.name()).apply();
            show();
            return true;
        });
        menu.show();
    }

    private ProjectList.Order savedOrder() {
        final String saved = settings().getString(ORDER, null);
        for (ProjectList.Order known : ProjectList.Order.values()) if (known.name().equals(saved)) return known;
        return ProjectList.Order.RECENT;
    }

    private SharedPreferences settings() { return activity.getSharedPreferences("mint_ui", Context.MODE_PRIVATE); }

    // ----------------------------------------------------------------- one project

    private void open(ProjectList.Entry entry) {
        if (!entry.readable) {
            new MaterialAlertDialogBuilder(activity).setTitle(entry.name).setMessage(R.string.project_unreadable_details)
                    .setPositiveButton(android.R.string.ok, null).show();
            return;
        }
        if (leaving) return;
        leaving = true;
        activity.startActivity(entry.id != null ? WorkspaceActivity.openProjectIntent(activity, entry.id)
                : WorkspaceActivity.openProjectFileIntent(activity, Objects.requireNonNull(entry.file)));
    }

    private void showActions(View anchor, ProjectList.Entry entry) {
        final PopupMenu menu = new PopupMenu(activity, anchor, Gravity.END);
        final boolean saved = entry.readable && entry.started, saving = Projects.isSaving(entry.id);
        add(menu, R.string.project_open, entry.readable, () -> open(entry));
        add(menu, R.string.project_share, saved, () -> share(entry));
        add(menu, R.string.project_rename, !saving, () -> rename(entry));
        add(menu, R.string.project_copy, saved && Projects.allowed(activity), () -> copy(entry));
        add(menu, R.string.project_delete, !saving, () -> delete(entry));
        menu.show();
    }

    private static void add(PopupMenu menu, @StringRes int label, boolean enabled, Runnable run) {
        menu.getMenu().add(label).setEnabled(enabled).setOnMenuItemClickListener(item -> {
            run.run();
            return true;
        });
    }

    private void share(ProjectList.Entry entry) {
        busy(1);
        Projects.share(activity, entry.id, entry.file, (uri, failure) -> {
            if (activity.isDestroyed()) return;
            busy(-1);
            // Nothing opens over another app that the user went to meanwhile.
            if (failure != null) tell(R.string.project_failed, ProjectTransfer.saveMessage(activity, failure));
            else if (activity.getLifecycle().getCurrentState().isAtLeast(Lifecycle.State.RESUMED)) Projects.send(activity, uri);
        });
    }

    private void copy(ProjectList.Entry entry) {
        busy(1);
        Projects.copy(activity, entry, (file, failure) -> {
            if (activity.isDestroyed()) return;
            busy(-1);
            if (failure == null) tell(R.string.project_copied, ProjectFiles.name(file));
            else tell(R.string.project_failed, ProjectTransfer.saveMessage(activity, failure));
        });
    }

    private void rename(ProjectList.Entry entry) {
        final View form = activity.getLayoutInflater().inflate(R.layout.dialog_project_name, null);
        final TextInputLayout box = form.findViewById(R.id.project_name_box);
        final EditText name = form.findViewById(R.id.project_name);
        name.setText(entry.name);
        name.selectAll();
        final AlertDialog dialog = new MaterialAlertDialogBuilder(activity).setTitle(R.string.project_rename_title).setView(form)
                .setPositiveButton(R.string.project_rename_button, null).setNegativeButton(android.R.string.cancel, null).create();
        final Runnable finish = () -> {
            box.setError(nameProblem(name.getText(), entry.name));
            if (box.getError() != null) return;
            dialog.dismiss();
            Projects.rename(activity, entry, name.getText().toString(), (nothing, failure) -> {
                if (activity.isDestroyed() || failure == null) return;
                if (failure instanceof ProjectFiles.NameTaken) Toast.makeText(activity, R.string.project_name_taken, Toast.LENGTH_LONG).show();
                else tell(R.string.project_failed, ProjectTransfer.saveMessage(activity, failure));
            });
        };
        name.addTextChangedListener(new AfterChange() {
            @Override public void afterTextChanged(Editable text) { box.setError(nameProblem(text, entry.name)); }
        });
        name.setOnEditorActionListener((view, action, event) -> {
            if (action == EditorInfo.IME_ACTION_DONE) finish.run();
            return action == EditorInfo.IME_ACTION_DONE;
        });
        dialog.show();
        // The dialog stays open while the name cannot be used.
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> finish.run());
        name.requestFocus();
    }

    private void delete(ProjectList.Entry entry) {
        if (entry.open) {
            Toast.makeText(activity, R.string.project_open_elsewhere, Toast.LENGTH_LONG).show();
            return;
        }
        new MaterialAlertDialogBuilder(activity).setTitle(activity.getString(R.string.project_delete_title, entry.name))
                .setMessage(entry.file == null ? activity.getString(R.string.project_delete_private)
                        : activity.getString(R.string.project_delete_file, Projects.path(entry.file)))
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.project_delete_button, (dialog, button) ->
                        Projects.delete(activity, entry, (clean, failure) -> {
                            if (activity.isDestroyed()) return;
                            if (failure instanceof ProjectStore.InUse)
                                Toast.makeText(activity, R.string.project_open_elsewhere, Toast.LENGTH_LONG).show();
                            else if (failure != null) tell(R.string.project_failed, ProjectTransfer.saveMessage(activity, failure));
                            else Toast.makeText(activity, clean ? R.string.project_deleted : R.string.project_deleted_partly, Toast.LENGTH_LONG).show();
                        })).show();
    }

    private void tell(@StringRes int message, Object detail) {
        Toast.makeText(activity, activity.getString(message, detail), Toast.LENGTH_LONG).show();
    }

    /** Shows that something runs, unless it is over at once. */
    private void busy(int change) {
        running += change;
        if (running > 0) progress.show();
        else progress.hide();
    }

    // ------------------------------------------------------------------- names

    private boolean isFree(String name) {
        if (entries != null) for (ProjectList.Entry entry : entries) if (entry.name.equalsIgnoreCase(name)) return false;
        return Projects.isFree(activity, name);
    }

    /** A name for a new project of this file. */
    String freeName(String file) {
        try { return ProjectFiles.freeName(file, this::isFree); }
        catch (IOException full) { return ProjectFiles.fileName(file); }
    }

    /** Why a project cannot have this name, or null. It can always keep the one it has. */
    @Nullable String nameProblem(CharSequence name, @Nullable String present) {
        if (name.toString().trim().isEmpty()) return activity.getString(R.string.project_name_empty);
        final String clean = ProjectFiles.fileName(name.toString());
        return clean.equalsIgnoreCase(present) || isFree(clean) ? null : activity.getString(R.string.project_name_taken);
    }

    // ----------------------------------------------------------------- the rows

    private record Row(ProjectList.Entry entry, String details, @Nullable String mark, @Nullable String problem, @DrawableRes int icon) {
        boolean looksLike(Row other) {
            return entry.name.equals(other.entry.name) && details.equals(other.details) && Objects.equals(mark, other.mark) &&
                    Objects.equals(problem, other.problem) && icon == other.icon && entry.started == other.entry.started;
        }
    }

    private final class Rows extends ListAdapter<Row, Holder> {
        Rows() {
            super(new DiffUtil.ItemCallback<Row>() {
                @Override public boolean areItemsTheSame(@NonNull Row before, @NonNull Row after) { return before.entry.isSame(after.entry); }
                @Override public boolean areContentsTheSame(@NonNull Row before, @NonNull Row after) { return before.looksLike(after); }
            });
        }

        @NonNull @Override public Holder onCreateViewHolder(@NonNull ViewGroup parent, int type) {
            final Holder holder = new Holder(LayoutInflater.from(parent.getContext()).inflate(R.layout.item_project, parent, false));
            holder.itemView.setOnClickListener(view -> on(holder, ProjectsPage.this::open));
            holder.itemView.setOnLongClickListener(view -> on(holder, entry -> showActions(holder.actions, entry)));
            holder.itemView.setOnContextClickListener(view -> view.performLongClick());
            holder.actions.setOnClickListener(view -> on(holder, entry -> showActions(view, entry)));
            holder.share.setOnClickListener(view -> on(holder, ProjectsPage.this::share));
            return holder;
        }

        /** A row that is just going away can still get a touch, but its project is gone. */
        private boolean on(Holder holder, Consumer<ProjectList.Entry> action) {
            final int position = holder.getBindingAdapterPosition();
            if (position == RecyclerView.NO_POSITION) return false;
            action.accept(getItem(position).entry);
            return true;
        }

        @Override public void onBindViewHolder(@NonNull Holder holder, int position) {
            final Row row = getItem(position);
            holder.icon.setImageResource(row.icon);
            holder.title.setText(row.entry.name);
            holder.details.setText(row.details);
            holder.mark.setText(row.mark);
            holder.mark.setVisibility(row.mark == null ? View.GONE : View.VISIBLE);
            holder.problem.setText(row.problem);
            holder.problem.setVisibility(row.problem == null ? View.GONE : View.VISIBLE);
            holder.share.setVisibility(activity.getResources().getBoolean(R.bool.projects_wide) ? View.VISIBLE : View.GONE);
            holder.share.setEnabled(row.entry.readable && row.entry.started);
            holder.share.setContentDescription(activity.getString(R.string.project_share_named, row.entry.name));
            holder.actions.setContentDescription(activity.getString(R.string.project_actions_named, row.entry.name));
        }
    }

    private static final class Holder extends RecyclerView.ViewHolder {
        final ImageView icon;
        final TextView title, details, mark, problem;
        final View share, actions;

        Holder(View view) {
            super(view);
            icon = view.findViewById(R.id.project_icon);
            title = view.findViewById(R.id.project_title);
            details = view.findViewById(R.id.project_details);
            mark = view.findViewById(R.id.project_mark);
            problem = view.findViewById(R.id.project_problem);
            share = view.findViewById(R.id.project_share);
            actions = view.findViewById(R.id.project_actions);
        }
    }

    /** The last line: why a file can be missing, and the way to it. */
    private final class Hint extends RecyclerView.Adapter<RecyclerView.ViewHolder> {
        @NonNull @Override public RecyclerView.ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int type) {
            final View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_project_hint, parent, false);
            view.setOnClickListener(line -> activity.openFromFolder());
            return new RecyclerView.ViewHolder(view) {};
        }

        @Override public void onBindViewHolder(@NonNull RecyclerView.ViewHolder holder, int position) {}
        @Override public int getItemCount() { return Projects.allowed(activity) ? 1 : 0; }
    }

    /** For what only looks at the finished text. */
    abstract static class AfterChange implements android.text.TextWatcher {
        @Override public final void beforeTextChanged(CharSequence text, int start, int count, int after) {}
        @Override public final void onTextChanged(CharSequence text, int start, int before, int count) {}
    }
}
