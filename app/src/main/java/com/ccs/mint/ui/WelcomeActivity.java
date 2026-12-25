package com.ccs.mint.ui;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.OnBackPressedCallback;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContract;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.widget.PopupMenu;
import androidx.core.graphics.Insets;
import androidx.core.os.BundleCompat;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;

import com.ccs.mint.R;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.IOException;
import java.io.InputStream;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** The start window: the projects of the device, what opens a file, and the examples. */
public final class WelcomeActivity extends MintActivity {
    private static final String SHOWING_LEARN = "showingLearn", PICKED = "pickedFile";
    private static final String EXTRA_LEARN = "com.ccs.mint.extra.LEARN";
    /** Where the document picker of Android finds the files that other apps put next to the projects. */
    private static final Uri FOLDER = DocumentsContract.buildDocumentUri("com.android.externalstorage.documents", "primary:Documents/Mint");

    static Intent learnCatalogIntent(Context context) {
        return new Intent(context, WelcomeActivity.class).putExtra(EXTRA_LEARN, true);
    }

    /** The document picker for any file. It starts in the given folder, or where the user was last. */
    private static final class PickFile extends ActivityResultContract<Uri, Uri> {
        @NonNull @Override public Intent createIntent(@NonNull Context context, @Nullable Uri folder) {
            final Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
            return folder == null ? intent : intent.putExtra(DocumentsContract.EXTRA_INITIAL_URI, folder);
        }

        @Override public Uri parseResult(int result, @Nullable Intent intent) {
            return result == Activity.RESULT_OK && intent != null ? intent.getData() : null;
        }
    }

    // Separate launchers keep what the file is for while the picker is open, also when Android ends Mint meanwhile.
    private final ActivityResultLauncher<Uri> openPicker = registerForActivityResult(new PickFile(), this::openFile);
    private final ActivityResultLauncher<Uri> newPicker = registerForActivityResult(new PickFile(), this::startProject);
    private final ActivityResultLauncher<String> folderAccess =
            registerForActivityResult(new ActivityResultContracts.RequestPermission(), this::folderAnswered);

    private final ExecutorService inspector = Executors.newSingleThreadExecutor();
    private final Map<LearnLesson, TextView> lessonStatus = new EnumMap<>(LearnLesson.class);
    private ProjectsPage projects;
    private View welcomePage, learnPage;
    private OnBackPressedCallback back;
    /** The file for a new project while Mint looks at it. */
    @Nullable private Uri picked;

    @Override
    protected void onCreate(@Nullable Bundle state) {
        super.onCreate(state);
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        setContentView(R.layout.activity_welcome);
        showVersion();
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.welcome_root), (view, insets) -> {
            Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsetsCompat.CONSUMED;
        });

        welcomePage = findViewById(R.id.welcome_page);
        learnPage = findViewById(R.id.learn_page);
        back = new OnBackPressedCallback(false) {
            @Override public void handleOnBackPressed() {
                if (isShowingLearn()) showLearn(false);
                else projects.showQuery(false);
            }
        };
        getOnBackPressedDispatcher().addCallback(this, back);
        projects = new ProjectsPage(this, state);
        if (state != null) picked = BundleCompat.getParcelable(state, PICKED, Uri.class);

        findViewById(R.id.welcome_new).setOnClickListener(view -> pick(newPicker, null));
        findViewById(R.id.welcome_open).setOnClickListener(view -> pick(openPicker, null));
        findViewById(R.id.projects_empty_learn).setOnClickListener(view -> showLearn(true));
        findViewById(R.id.projects_empty_hint).setOnClickListener(view -> openFromFolder());
        final View menu = findViewById(R.id.projects_menu);
        if (menu != null) menu.setOnClickListener(this::openMenu);
        else bindPanel();

        final WorkspaceLook look = WorkspaceLook.of(this);
        MaterialButton views = findViewById(R.id.learn_workspace_reference);
        views.setText(look.text(R.string.lesson_workspace_reference));
        views.setOnClickListener(view -> WorkspaceHelp.showViews(this));
        findViewById(R.id.learn_back).setOnClickListener(view -> showLearn(false));
        ViewGroup lessons = findViewById(R.id.learn_examples);
        for (LearnLesson lesson : LearnLesson.values()) addLesson(lessons, lesson);

        showPage(state != null && state.getBoolean(SHOWING_LEARN));
        if (state == null) handleIntent(getIntent());
    }

    private void showVersion() {
        TextView version = findViewById(R.id.welcome_version);
        try {
            String versionName = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
            if (versionName != null && !versionName.isEmpty()) {
                version.setText(versionName);
                version.setVisibility(View.VISIBLE);
            }
        } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
            // Keep the version label hidden if package metadata is unavailable.
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIntent(intent);
    }

    private void handleIntent(@Nullable Intent intent) {
        if (intent == null) return;
        if (Intent.ACTION_VIEW.equals(intent.getAction())) {
            openFile(intent.getData());
        } else {
            showLearn(intent.getBooleanExtra(EXTRA_LEARN, false));
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        projects.read();
        if (picked != null) inspect(picked);
    }

    @Override
    protected void onResume() {
        super.onResume();
        projects.resume();
        SharedPreferences progress = LearnLesson.progress(this);
        int completed = 0;
        for (Map.Entry<LearnLesson, TextView> status : lessonStatus.entrySet()) {
            boolean done = status.getKey().isComplete(progress);
            status.getValue().setVisibility(done ? View.VISIBLE : View.GONE);
            if (done) ++completed;
        }
        TextView total = findViewById(R.id.learn_catalog_progress);
        total.setText(getString(R.string.lesson_catalog_progress, completed, lessonStatus.size()));
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle state) {
        state.putBoolean(SHOWING_LEARN, isShowingLearn());
        state.putParcelable(PICKED, picked);
        projects.save(state);
        super.onSaveInstanceState(state);
    }

    @Override
    protected void onDestroy() {
        projects.close();
        inspector.shutdownNow();
        super.onDestroy();
    }

    ProjectsPage projects() { return projects; }

    // ------------------------------------------------------------------- pages

    private boolean isShowingLearn() { return learnPage.getVisibility() == View.VISIBLE; }

    private void showLearn(boolean showing) {
        showPage(showing);
        learnPage.scrollTo(0, 0);
    }

    private void showPage(boolean showingLearn) {
        welcomePage.setVisibility(showingLearn ? View.GONE : View.VISIBLE);
        learnPage.setVisibility(showingLearn ? View.VISIBLE : View.GONE);
        searchChanged();
        ViewCompat.setAccessibilityPaneTitle(showingLearn ? learnPage : welcomePage,
                getString(showingLearn ? R.string.learn_title : R.string.projects_title));
    }

    /** Going back leaves the examples or ends the search before it leaves the window. */
    void searchChanged() { back.setEnabled(isShowingLearn() || projects.isSearching()); }

    private void addLesson(ViewGroup lessons, LearnLesson lesson) {
        View card = getLayoutInflater().inflate(R.layout.item_learn_example, lessons, false);
        ((TextView) card.findViewById(R.id.learn_example_title)).setText(lesson.title);
        ((TextView) card.findViewById(R.id.learn_example_info)).setText(lesson.summary);
        lessonStatus.put(lesson, card.findViewById(R.id.learn_example_status));
        MaterialButton open = card.findViewById(R.id.learn_example_open);
        open.setText(getString(R.string.learn_open_example, getString(lesson.title)));
        open.setOnClickListener(view -> startActivity(WorkspaceActivity.learnIntent(this, lesson.id)));
        lessons.addView(card);
    }

    // ---------------------------------------------------- the side panel, the menu

    private void bindPanel() {
        findViewById(R.id.welcome_learn).setOnClickListener(view -> showLearn(true));
        MaterialButton look = findViewById(R.id.welcome_look), language = findViewById(R.id.welcome_language);
        look.setText(lookLabel());
        look.setOnClickListener(view -> chooseLook());
        language.setText(languageLabel());
        language.setOnClickListener(view -> chooseLanguage());
        findViewById(R.id.welcome_help).setOnClickListener(view -> WorkspaceHelp.show(this));
    }

    /** What stands beside the projects on a large screen. */
    private void openMenu(View button) {
        PopupMenu menu = new PopupMenu(this, button, Gravity.END);
        addLine(menu, getString(R.string.learn_title), () -> showLearn(true));
        addLine(menu, lookLabel(), this::chooseLook);
        addLine(menu, languageLabel(), this::chooseLanguage);
        addLine(menu, getString(R.string.projects_help), () -> WorkspaceHelp.show(this));
        menu.show();
    }

    private static void addLine(PopupMenu menu, String label, Runnable run) {
        menu.getMenu().add(label).setOnMenuItemClickListener(item -> {
            run.run();
            return true;
        });
    }

    private String lookLabel() { return getString(R.string.look_current, getString(WorkspaceLook.of(this).label)); }

    /** The lessons and the help follow the look, so the page is made anew. */
    private void chooseLook() { WorkspaceLook.choose(this, this::recreate); }

    private CharSequence[] languages() {
        return new CharSequence[]{getText(R.string.mint_language_english), getText(R.string.mint_language_ukrainian)};
    }

    private int languageIndex() { return UKRAINIAN.equals(language(this)) ? 1 : 0; }

    private String languageLabel() { return getString(R.string.mint_language_current, languages()[languageIndex()]); }

    private void chooseLanguage() {
        new MaterialAlertDialogBuilder(this).setTitle(R.string.mint_language)
                .setSingleChoiceItems(languages(), languageIndex(), (dialog, selection) -> {
                    dialog.dismiss();
                    chooseLanguage(selection == 1 ? UKRAINIAN : ENGLISH);
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    // ------------------------------------------------------------------- files

    void openFromFolder() { pick(openPicker, FOLDER); }

    private void pick(ActivityResultLauncher<Uri> picker, @Nullable Uri folder) {
        try {
            picker.launch(folder);
        } catch (ActivityNotFoundException error) {
            Toast.makeText(this, R.string.projects_no_picker, Toast.LENGTH_LONG).show();
        }
    }

    private static boolean isFile(@Nullable Uri uri) {
        return uri != null && (ContentResolver.SCHEME_CONTENT.equals(uri.getScheme()) || ContentResolver.SCHEME_FILE.equals(uri.getScheme()));
    }

    private void openFile(@Nullable Uri uri) {
        if (isFile(uri)) startActivity(WorkspaceActivity.openFileIntent(this, uri));
    }

    private void startProject(@Nullable Uri uri) {
        if (!isFile(uri)) return;
        picked = uri;
        inspect(uri);
    }

    private record Picked(String name, long size, boolean project) {}

    /** Looks at the file for a new project behind the screen, because it can be in a cloud. */
    private void inspect(Uri uri) {
        inspector.execute(() -> {
            final Picked file = look(uri);
            runOnUiThread(() -> {
                // When the window went to the back meanwhile, it asks again as soon as it returns.
                if (isDestroyed() || !uri.equals(picked) || getSupportFragmentManager().isStateSaved()) return;
                picked = null;
                if (file.project) openFile(uri);
                else NewProjectDialog.of(uri, file.name, file.size).show(getSupportFragmentManager(), "new-project");
            });
        });
    }

    private Picked look(Uri uri) {
        long size = -1;
        try (Cursor cursor = getContentResolver().query(uri, new String[]{OpenableColumns.SIZE}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst() && !cursor.isNull(0)) size = cursor.getLong(0);
        } catch (RuntimeException unknown) {
            // The size is only shown.
        }
        boolean project;
        try (InputStream input = getContentResolver().openInputStream(uri)) {
            project = input != null && ProjectArchive.peek(input) != null;
        } catch (ProjectArchive.UnsupportedVersion newer) {
            project = true;
        } catch (IOException | RuntimeException unreadable) {
            project = false;
        }
        return new Picked(WorkspaceViewModel.displayName(this, uri), size, project);
    }

    // ----------------------------------------------------- the folder before Android 11

    void askForFolder() { folderAccess.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE); }

    private void folderAnswered(boolean allowed) {
        if (!allowed) Toast.makeText(this, R.string.project_folder_denied, Toast.LENGTH_LONG).show();
        projects.read();
    }
}
