package com.ccs.mint.ui;

import android.app.Dialog;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Bundle;
import android.text.Editable;
import android.text.format.Formatter;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.ArrayAdapter;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;
import androidx.core.os.BundleCompat;
import androidx.fragment.app.DialogFragment;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;
import com.ccs.mint.core.RawArchitecture;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.MaterialAutoCompleteTextView;
import com.google.android.material.textfield.TextInputLayout;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.List;

/** Asks for the name of a new project and, when Mint cannot find out itself, what its file is. */
public final class NewProjectDialog extends DialogFragment {
    private static final String FILE = "file", NAME = "name", SIZE = "size", TYPE = "type", PROCESSOR = "processor";
    private static final int AUTOMATIC = 0, RAW = 1, MACH_O = 2;
    private static final String[] MACH_O_PROCESSORS = {"aarch64", "x86-64", "x86-32", "arm"};
    private static final String[] MACH_O_LABELS = {"AArch64", "x86-64", "x86-32", "ARM"};

    private int type;
    private int processor;
    private RawArchitecture[] processors = {};
    private Thread search;

    private View form;
    private TextInputLayout nameBox, processorBox, baseBox, entryBox;
    private EditText name, base, entry;
    private MaterialAutoCompleteTextView processorField;
    private CheckBox bigEndian;

    static NewProjectDialog of(Uri file, String name, long size) {
        final Bundle arguments = new Bundle();
        arguments.putParcelable(FILE, file);
        arguments.putString(NAME, name);
        arguments.putLong(SIZE, size);
        final NewProjectDialog dialog = new NewProjectDialog();
        dialog.setArguments(arguments);
        return dialog;
    }

    /** The name of a decoder in a list. */
    static String label(RawArchitecture architecture) {
        return architecture.name + " — " + architecture.pointerSize * 8 + "-bit" + (architecture.numericId < 128 ? ""
                : architecture.hasLifter ? " (plugin decoder + semantic lifter)" : " (plugin decoder; no lifter)");
    }

    private WelcomeActivity activity() { return (WelcomeActivity) requireActivity(); }

    private Uri file() { return BundleCompat.getParcelable(requireArguments(), FILE, Uri.class); }

    @NonNull @Override
    public Dialog onCreateDialog(@Nullable Bundle state) {
        final WelcomeActivity activity = activity();
        form = getLayoutInflater().inflate(R.layout.dialog_new_project, null);
        nameBox = form.findViewById(R.id.new_project_name_box);
        name = form.findViewById(R.id.new_project_name);
        processorBox = form.findViewById(R.id.new_project_processor_box);
        processorField = form.findViewById(R.id.new_project_processor);
        baseBox = form.findViewById(R.id.new_project_base_box);
        base = form.findViewById(R.id.new_project_base);
        entryBox = form.findViewById(R.id.new_project_entry_box);
        entry = form.findViewById(R.id.new_project_entry);
        bigEndian = form.findViewById(R.id.new_project_big_endian);

        final String file = requireArguments().getString(NAME);
        final long size = requireArguments().getLong(SIZE);
        final TextView sizeView = form.findViewById(R.id.new_project_size);
        ((TextView) form.findViewById(R.id.new_project_file)).setText(file);
        sizeView.setText(Formatter.formatShortFileSize(activity, size));
        sizeView.setVisibility(size < 0 ? View.GONE : View.VISIBLE);

        name.addTextChangedListener(new ProjectsPage.AfterChange() {
            @Override public void afterTextChanged(Editable text) {
                nameBox.setError(activity.projects().nameProblem(text, null));
                showPlace();
            }
        });
        name.setOnEditorActionListener((view, action, event) -> {
            if (action == EditorInfo.IME_ACTION_DONE) create();
            return action == EditorInfo.IME_ACTION_DONE;
        });
        if (state == null) name.setText(activity.projects().freeName(file));
        final ProjectsPage.AfterChange corrected = new ProjectsPage.AfterChange() {
            @Override public void afterTextChanged(Editable text) {
                baseBox.setError(null);
                entryBox.setError(null);
            }
        };
        // Set in the layout, the typeface would be that of the labels too.
        for (EditText address : new EditText[]{base, entry}) {
            address.setTypeface(Typeface.MONOSPACE);
            address.addTextChangedListener(corrected);
        }

        type = state == null ? AUTOMATIC : state.getInt(TYPE);
        processor = state == null ? 0 : state.getInt(PROCESSOR);
        final String[] types = {getString(R.string.project_type_auto), getString(R.string.project_type_raw), getString(R.string.project_type_macho)};
        final MaterialAutoCompleteTextView typeField = form.findViewById(R.id.new_project_type);
        typeField.setSimpleItems(types);
        typeField.setText(types[type], false);
        typeField.setOnItemClickListener((parent, view, position, id) -> {
            if (type == position) return;
            type = position;
            processor = 0;
            showType();
        });
        processorField.setOnItemClickListener((parent, view, position, id) -> {
            processor = position;
            showProcessor();
        });
        showType();
        showPlace();

        return new MaterialAlertDialogBuilder(activity).setTitle(R.string.project_new).setView(form)
                .setPositiveButton(R.string.project_create, null).setNegativeButton(android.R.string.cancel, null).create();
    }

    @Override
    public void onSaveInstanceState(@NonNull Bundle state) {
        super.onSaveInstanceState(state);
        state.putInt(TYPE, type);
        state.putInt(PROCESSOR, processor);
    }

    @Override
    public void onStart() {
        super.onStart();
        final AlertDialog dialog = (AlertDialog) requireDialog();
        // The dialog stays open while something in it cannot be used.
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(button -> create());
        dialog.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE | WindowManager.LayoutParams.SOFT_INPUT_STATE_HIDDEN);
        if (search == null) findPresent();
    }

    @Override
    public void onDestroy() {
        if (search != null) search.interrupt();
        super.onDestroy();
    }

    private void showType() {
        form.findViewById(R.id.new_project_raw).setVisibility(type == RAW ? View.VISIBLE : View.GONE);
        form.findViewById(R.id.new_project_raw_details).setVisibility(type == RAW ? View.VISIBLE : View.GONE);
        processorBox.setVisibility(type == AUTOMATIC ? View.GONE : View.VISIBLE);
        processorBox.setError(null);
        String[] labels = MACH_O_LABELS;
        if (type == RAW) {
            try {
                processors = MintSession.rawArchitectures();
                RawImportConfig.installArchitectures(processors);
            } catch (RuntimeException | LinkageError failure) {
                processors = new RawArchitecture[0];
                processorBox.setError(getString(R.string.ws_decoder_error, failure.getMessage()));
            }
            labels = new String[processors.length];
            for (int i = 0; i < labels.length; i++) labels[i] = label(processors[i]);
        }
        processorField.setSimpleItems(labels);
        processorField.setText(processor < labels.length ? labels[processor] : "", false);
        showProcessor();
    }

    private void showProcessor() {
        final boolean both = type == RAW && processor < processors.length && processors[processor].id.equals("aarch64");
        bigEndian.setVisibility(both ? View.VISIBLE : View.GONE);
        baseBox.setError(null);
        entryBox.setError(null);
    }

    private void showPlace() {
        ((TextView) form.findViewById(R.id.new_project_place)).setText(Projects.allowed(requireContext())
                ? getString(R.string.project_place, ProjectFiles.fileName(name.getText().toString())) : getString(R.string.project_place_private));
    }

    private void create() {
        nameBox.setError(activity().projects().nameProblem(name.getText(), null));
        if (nameBox.getError() != null) {
            name.requestFocus();
            return;
        }
        final RawImportConfig config;
        try {
            if (type == RAW && processor >= processors.length) return;
            config = type == AUTOMATIC ? null : type == MACH_O ? RawImportConfig.machOSlice(MACH_O_PROCESSORS[processor])
                    : RawImportConfig.fromHex(processors[processor].id + (bigEndian.getVisibility() == View.VISIBLE && bigEndian.isChecked() ? ":be" : ""),
                            base.getText().toString(), entry.getText().toString());
        } catch (RawImportConfig.BadAddress wrong) {
            final TextInputLayout box = wrong.base ? baseBox : entryBox;
            box.setError(switch (wrong.problem) {
                case NOT_HEXADECIMAL -> getString(R.string.project_not_hex);
                case BELOW_BASE -> getString(R.string.project_below_base);
                case NOT_ALIGNED -> getString(R.string.project_not_aligned, wrong.alignment);
                case TOO_LARGE -> getString(R.string.project_too_large);
            });
            (wrong.base ? base : entry).requestFocus();
            return;
        } catch (IllegalArgumentException wrong) {
            processorBox.setError(wrong.getMessage());
            return;
        }
        leave(WorkspaceActivity.createProjectIntent(requireContext(), file(), name.getText().toString(), config));
    }

    private void leave(Intent intent) {
        dismiss();
        startActivity(intent);
    }

    // ------------------------------------------------- the project that is there

    /** Looks behind the screen whether the same file already has a project, so that nobody makes a second one by mistake. */
    private void findPresent() {
        final Context context = requireContext().getApplicationContext();
        final Uri file = file();
        search = new Thread(() -> {
            try {
                final String hash = hash(context, file);
                ProjectList.Entry present = null;
                final List<ProjectList.Entry> entries = Projects.list(context);
                for (ProjectList.Entry entry : entries)
                    if (hash.equals(entry.binary) && entry.readable && (present == null || entry.time > present.time)) present = entry;
                final ProjectList.Entry found = present;
                if (found != null) form.post(() -> showPresent(found));
            } catch (IOException | GeneralSecurityException | RuntimeException unreadable) {
                // Opening the file will say what is wrong with it.
            }
        }, "present-project");
        search.start();
    }

    private static String hash(Context context, Uri file) throws IOException, GeneralSecurityException {
        final MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = context.getContentResolver().openInputStream(file)) {
            if (input == null) throw new IOException("Cannot read " + file);
            final byte[] buffer = new byte[65536];
            for (int count; (count = input.read(buffer)) != -1; ) {
                if (Thread.interrupted()) throw new IOException("Not needed any more");
                digest.update(buffer, 0, count);
            }
        }
        return ProjectArchive.hex(digest.digest());
    }

    private void showPresent(ProjectList.Entry present) {
        if (!isAdded()) return;
        ((TextView) form.findViewById(R.id.new_project_present_text)).setText(getString(R.string.project_exists, present.name));
        form.findViewById(R.id.new_project_present_open).setOnClickListener(button -> leave(present.id != null
                ? WorkspaceActivity.openProjectIntent(requireContext(), present.id)
                : WorkspaceActivity.openProjectFileIntent(requireContext(), present.file)));
        form.findViewById(R.id.new_project_present).setVisibility(View.VISIBLE);
    }
}
