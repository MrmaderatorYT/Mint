package com.ccs.mint.ui;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.text.Editable;
import android.text.SpannableString;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.text.style.ClickableSpan;
import android.text.method.LinkMovementMethod;
import android.view.KeyEvent;
import android.view.KeyboardShortcutGroup;
import android.view.Menu;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.LinearLayout;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.IntentCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.lifecycle.ViewModelProvider;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;
import com.ccs.mint.ui.components.GraphView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.progressindicator.LinearProgressIndicator;
import com.google.android.material.tabs.TabLayout;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;

/**
 * The whole workspace: pick a binary, browse its functions, read one as
 * disassembly, IR or pseudo-C.
 *
 * <p>One pane is visible at a time. A desktop reverse engineering tool puts the
 * function list, the listing and the decompiler side by side, and that layout does
 * not survive being scaled to a phone: at this width four panes leave the listing
 * about twenty characters wide, which cannot show an instruction's operands — the
 * part that carries the meaning. So the panes became destinations, and each gets
 * the full width.
 *
 * <p>That is the first of two looks. The other one, {@link GhidraWorkspace}, shows several windows at once for people
 * who know Ghidra. {@link WorkspaceScreen} is what the rest of this class needs of a look.
 *
 * <p>Everything shown comes from {@link MintSession}. There is deliberately no
 * sample data: a screen that renders a plausible function the engine never produced
 * is worse than an empty one, because nothing distinguishes it from a working tool.
 */
public final class WorkspaceActivity extends MintActivity {

    private static final String ACTION_CREATE = "com.ccs.mint.action.CREATE_PROJECT";
    private static final String ACTION_LEARN = "com.ccs.mint.action.OPEN_LESSON";
    private static final String ACTION_PROJECT = "com.ccs.mint.action.OPEN_PROJECT";
    private static final String ACTION_PROJECT_FILE = "com.ccs.mint.action.OPEN_PROJECT_FILE";
    private static final String EXTRA_INPUT = "input_uri";
    private static final String EXTRA_ID = "project_id";
    private static final String EXTRA_NAME = "project_name", EXTRA_ARCHITECTURE = "architecture", EXTRA_BASE = "base", EXTRA_ENTRY = "entry";
    private static final String STATE_PROJECT = "opened_project_id";
    private static final String STATE_OPEN_FUNCTIONS = "open_function_entries";

    static Intent openFileIntent(Context context, Uri uri) {
        return inputIntent(context, Intent.ACTION_VIEW, uri);
    }

    /** A new project with this name. Without a configuration Mint finds out itself what the file is. */
    static Intent createProjectIntent(Context context, Uri uri, String name, @Nullable RawImportConfig config) {
        Intent intent = inputIntent(context, ACTION_CREATE, uri).putExtra(EXTRA_NAME, name);
        return config == null ? intent : intent.putExtra(EXTRA_ARCHITECTURE, config.architecture)
                .putExtra(EXTRA_BASE, config.baseAddress).putExtra(EXTRA_ENTRY, config.entryAddress);
    }

    private static Intent inputIntent(Context context, String action, Uri uri) {
        Intent intent = new Intent(context, WorkspaceActivity.class).setAction(action);
        // Keep a file: URI inside this app; content: URIs carry their read grant.
        if ("content".equals(uri.getScheme())) {
            return intent.setData(uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        }
        return intent.putExtra(EXTRA_INPUT, uri);
    }

    static Intent learnIntent(Context context, String exampleId) {
        return new Intent(context, WorkspaceActivity.class).setAction(ACTION_LEARN).putExtra(EXTRA_ID, exampleId);
    }

    static Intent openProjectIntent(Context context, String projectId) {
        return new Intent(context, WorkspaceActivity.class).setAction(ACTION_PROJECT).putExtra(EXTRA_ID, projectId);
    }

    /** A file in the folder of the projects that was not opened here yet. */
    static Intent openProjectFileIntent(Context context, java.io.File file) {
        return new Intent(context, WorkspaceActivity.class).setAction(ACTION_PROJECT_FILE).putExtra(EXTRA_NAME, file.getName());
    }

    private static final int PAGE = 512;
    private static final int OPEN_REQUEST = 1;
    static final int EXPORT_REQUEST = 2;
    static final int SCRIPT_REQUEST = 3;
    private static final int COMPARISON_REQUEST = 4;
    private static final int PLUGIN_REQUEST = 5;
    static final int LIBRARY_REQUEST = 6;
    private static final int TRACKING_SAVE_REQUEST = 7;
    private static final int TRACKING_LOAD_REQUEST = 8;
    static final int PROJECT_SAVE_REQUEST = 9;
    static final int PROJECT_OPEN_REQUEST = 10;
    static final int DEBUG_IMPORT_REQUEST = 11;
    private static final int SANDBOX_PLUGIN_REQUEST = 12;
    private static final int PSEUDO_C_EXPORT_REQUEST = 13;
    private static final int REVIEWED_PATCH_EXPORT_REQUEST = 14;
    private static final int SOURCE_FOLDER_REQUEST = 15;
    private static final int STORAGE_REQUEST = 16;
    /** How the engine says that it does not know a file. */
    private static final String UNKNOWN_FORMAT = "unrecognised native container";
    /** What the editor of a Lua script starts with. */
    static final String SCRIPT_EXAMPLE = "for _, f in ipairs(mint.functions()) do\n  print(f.entry, f.name, f.origin)\nend";
    private static final String STATE_SOURCE_ADDRESS = "source-address";
    private static final String STATE_SOURCE_FILE = "source-file";
    /** The address and recorded path that wait for a folder. */
    private long pendingSourceAddress;
    @Nullable private String pendingSourceFile;
    private com.ccs.mint.plugin.SandboxPluginClient sandboxPlugin;
    private boolean sandboxPreparing;
    private java.util.concurrent.atomic.AtomicBoolean sandboxCopyCancelled;
    private java.util.concurrent.atomic.AtomicBoolean searchCancel;
    private java.util.concurrent.atomic.AtomicBoolean scriptCancel;
    private RawImportConfig pendingRawImport;
    private long viewGeneration;

    private ExecutorService worker;
    private WorkspaceViewModel model;
    private WorkspaceLook look;
    private WorkspaceScreen screen;

    private MintSession session;
    private final List<FunctionRow> functions = new ArrayList<>();
    private final List<FunctionRow> visible = new ArrayList<>();
    private FunctionRow selected;
    /// Functions the user has open, in the order they were opened. `selected` is
    /// always one of these, or null when none are.
    private final List<FunctionRow> openFunctions = new ArrayList<>();
    @Nullable private long[] pendingOpenFunctions;
    /// The Log pane text. Bounded: a long session must not grow this without limit.
    private final LogRing logRing = new LogRing();
    private String log = "";

    private View empty;
    private View content;
    private LinearProgressIndicator progress;
    private View openingStatus;
    private TextView openingPhase;
    private int openingPhaseLabel;
    private boolean paneBusy;
    private int pendingProjectTasks;
    private TextView title;
    private TextView subtitle;
    private TextView supportStatus;
    /** Full cell text behind {@link #supportStatus}; null when no cell was resolved. */
    String supportDetails;
    private EditText filter;
    private RecyclerView list;
    private RecyclerView.ItemAnimator listAnimator;
    private TextView text;
    private ScrollView textScroll;
    private MaterialButton pseudoDiagnostics;
    private androidx.appcompat.app.AlertDialog pseudoDiagnosticsDialog;
    private GraphView graph;
    private View cancel;
    private View returnToWelcome;
    private View learnControls;
    private LearnLesson lesson;
    private LearnGuide learnGuide;
    private boolean showGuideOnOpen;
    private TabLayout nav;
    private ViewGroup openChips;
    private View openScroll;

    private final LineAdapter adapter = new LineAdapter();
    private Highlighter highlighter;
    private PatchDialogCode patchDialogCode;
    private androidx.appcompat.app.AlertDialog betaNotice;
    private boolean betaNoticeConsidered;
    private int dimColour;
    private int pane = Pane.FUNCTIONS;
    private long listingAddress;
    private long pendingAddress = -1;
    private NavigationHistory history;
    private SourceListing sourceListing;
    private SourceListing restoreSourceScroll;
    private Long revealAddress;
    private int reversePane = Pane.C;
    private ListingOrigin reverseListing;
    private android.os.Parcelable restoreListingScroll;

    private static final class ListingOrigin {
        final FunctionRow function;
        final long address;
        final SourceListing source;
        final android.os.Parcelable scroll;

        ListingOrigin(FunctionRow function, long address, SourceListing source, android.os.Parcelable scroll) {
            this.function = function;
            this.address = address;
            this.source = source;
            this.scroll = scroll;
        }
    }

    private static final class SourceListing {
        final long entry, previousAddress, start, end;
        final int scrollX, scrollY;

        SourceListing(long entry, long previousAddress, long start, long end, int scrollX, int scrollY) {
            this.entry = entry;
            this.previousAddress = previousAddress;
            this.start = start;
            this.end = end;
            this.scrollX = scrollX;
            this.scrollY = scrollY;
        }
    }
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Runnable progressPoll = new Runnable() {
        @Override public void run() {
            if (!model.isOpening() || isFinishing() || isDestroyed()
                    || !getLifecycle().getCurrentState().isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)) return;
            int label = model.openingPhaseLabel();
            if (label != openingPhaseLabel) {
                openingPhase.setText(label);
                openingPhaseLabel = label;
            }
            main.postDelayed(this, uiSettings().progressIntervalMs());
        }
    };

    /** One row of the function table, kept flat so the list can hold thousands. */
    private static final class FunctionRow {
        long entry;
        int size;
        int instructions;
        String name;

        String label() {
            return name == null || name.isEmpty()
                    ? String.format(Locale.US, "sub_%x", entry) : name;
        }
    }

    @Override
    protected void onCreate(@Nullable Bundle state) {
        super.onCreate(state);
        if (state != null) {
            pendingSourceFile = state.getString(STATE_SOURCE_FILE);
            pendingSourceAddress = state.getLong(STATE_SOURCE_ADDRESS);
        }
        getOnBackPressedDispatcher().addCallback(this, new androidx.activity.OnBackPressedCallback(true) {
            @Override public void handleOnBackPressed() {
                if (model.isOpening()) {
                    model.cancel();
                    return;
                }
                if (screen.back()) return;
                setEnabled(false);
                try {
                    getOnBackPressedDispatcher().onBackPressed();
                } finally {
                    setEnabled(true);
                }
            }
        });
        model = new ViewModelProvider(this).get(WorkspaceViewModel.class);
        worker = model.worker();
        history = model.navigationHistory();
        pane = model.pane();
        pendingAddress = model.selectedAddress();
        listingAddress = model.listingAddress();
        if (state != null) {
            // A replacement may have completed after this Activity saved its prior project.
            String currentProject = model.openedProjectId();
            if (currentProject == null) {
                pane = state.getInt("pane", pane);
                pendingAddress = state.getLong("selected", pendingAddress);
                listingAddress = state.getLong("listing", listingAddress);
                model.rememberWorkspace(pendingAddress, listingAddress, pane);
            } else if (currentProject.equals(state.getString(STATE_PROJECT))) {
                pendingOpenFunctions = state.getLongArray(STATE_OPEN_FUNCTIONS);
            }
            String rawArch = state.getString("pendingRawArch");
            if (rawArch != null) {
                try{pendingRawImport = new RawImportConfig(rawArch,state.getLong("pendingRawBase"),state.getLong("pendingRawEntry"));}
                catch(IllegalArgumentException e){main.post(()->{if(!isDestroyed())showProjectError(getString(R.string.ws_decoder_pending));});}
            }
        }
        // Edge to edge, then pad the content back by hand. Without this the title is
        // drawn underneath the status bar clock, which is what the old layout did.
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);
        look = WorkspaceLook.of(this);
        final boolean ghidra = look == WorkspaceLook.GHIDRA;
        setContentView(ghidra ? R.layout.activity_ghidra : R.layout.activity_workspace);
        highlighter = new Highlighter(this, uiSettings().syntaxColors());
        patchDialogCode = new PatchDialogCode(this, highlighter, look);
        dimColour = androidx.core.content.ContextCompat.getColor(
                this, R.color.syn_address);

        empty = findViewById(R.id.empty);
        content = findViewById(R.id.content);
        progress = findViewById(R.id.progress);
        openingStatus = findViewById(R.id.opening_status);
        openingPhase = findViewById(R.id.opening_phase);
        title = findViewById(R.id.title);
        supportStatus = findViewById(R.id.support_status);
        cancel = findViewById(R.id.cancel_analysis);
        returnToWelcome = findViewById(R.id.return_to_welcome);
        learnControls = findViewById(R.id.learn_controls);
        configureLesson(state == null);
        screen = ghidra ? new GhidraWorkspace(this, model, highlighter, state) : createTabs();

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.root), (view, insets) -> {
            Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsetsCompat.CONSUMED;
        });

        findViewById(R.id.open).setOnClickListener(v -> pickFile());
        returnToWelcome.setOnClickListener(v -> returnToWelcome(false));
        findViewById(R.id.try_example).setOnClickListener(v -> returnToWelcome(true));
        cancel.setOnClickListener(v -> {
            if (model.cancelEdit()) {
                cancel.setEnabled(false);
            } else if (searchCancel != null) {
                searchCancel.set(true);
                cancel.setEnabled(false);
            } else if (scriptCancel != null) {
                scriptCancel.set(true);
                cancel.setEnabled(false);
            } else if (model.isOpening()) model.cancel();
            else if(sandboxPlugin!=null)sandboxPlugin.close();
            else if(sandboxPreparing && sandboxCopyCancelled!=null)sandboxCopyCancelled.set(true);
        });

        model.editing().observe(this, ignored -> updateBusy());
        model.state().observe(this, current -> {
            MintSession active = model.session();
            if (active != null && !model.isOpening() && !betaNoticeConsidered) {
                // Let the opening phase and Stop remain accessible on the first open.
                betaNoticeConsidered = true;
                showBetaNoticeOnce();
            }
            if (active != null && session != active) {
                if (session != null) screen.replaced();
                onOpened(model.name());
                // An unfinished save or a lost history is never silent: the
                // recovery policy line of this project goes into the log.
                String recovery = active.recoveryText().trim();
                if (!recovery.startsWith("recovery: no unfinished")) screen.log(recovery);
            }
            updateBusy();
            if (active == null && current.phase == WorkspaceViewModel.Phase.OPENING) {
                empty.setVisibility(View.GONE);
                content.setVisibility(View.GONE);
                supportStatus.setVisibility(View.GONE);
                supportDetails = null;
            } else if (current.phase == WorkspaceViewModel.Phase.FAILED) {
                String error = getString(R.string.ws_open_failed, current.message);
                screen.log(error);
                if (active != null) {
                    showProjectError(error);
                    return;
                }
                empty.setVisibility(View.GONE);
                content.setVisibility(View.VISIBLE);
                screen.show(Pane.LOG);
                showOpenFailure(current.message);
            } else if (current.phase == WorkspaceViewModel.Phase.CANCELED) {
                if (active == null) returnToWelcome(false);
                else screen.log(getString(R.string.ws_open_cancelled));
            }
        });

        model.whenGivenAway(() -> {
            model.state().removeObservers(this);
            session = null;
            screen.destroy();
            // Nothing can be touched any more until Android has removed the window.
            findViewById(android.R.id.content).setVisibility(View.GONE);
            finish();
        });
        if (model.claimInitialLaunch()) {
            String savedProject = state == null ? null : state.getString(STATE_PROJECT);
            if (savedProject != null) model.openSavedProject(this, savedProject);
            else handleLaunchIntent(getIntent());
        }
    }

    /** The tabs: one view at a time, each with the whole width. */
    private WorkspaceScreen createTabs() {
        subtitle = findViewById(R.id.subtitle);
        supportStatus.setOnClickListener(view -> showSupportDetails());
        filter = findViewById(R.id.filter);
        list = findViewById(R.id.list);
        listAnimator = list.getItemAnimator();
        if (uiSettings().reduceMotion()) list.setItemAnimator(null);
        text = findViewById(R.id.text);
        uiSettings().applyCode(text);
        text.setMovementMethod(LinkMovementMethod.getInstance());
        textScroll = findViewById(R.id.text_scroll);
        if (!uiSettings().wrapLines()) {
            textScroll.removeView(text);
            addWideCode(textScroll, text);
        }
        pseudoDiagnostics = findViewById(R.id.pseudo_diagnostics);
        graph = findViewById(R.id.graph);
        graph.setCodeFont(uiSettings().codeTypeface(), uiSettings().codeSize());
        nav = findViewById(R.id.nav);
        openChips = findViewById(R.id.open_functions);
        openScroll = findViewById(R.id.open_scroll);
        if (!Pane.valid(pane)) pane = Pane.FUNCTIONS;

        list.setLayoutManager(new LinearLayoutManager(this));
        adapter.setStateRestorationPolicy(RecyclerView.Adapter.StateRestorationPolicy.PREVENT_WHEN_EMPTY);
        list.setAdapter(adapter);

        findViewById(R.id.open_another).setOnClickListener(v -> pickFile());
        findViewById(R.id.help).setOnClickListener(v -> WorkspaceHelp.show(this));
        findViewById(R.id.about).setOnClickListener(v -> showLicences());
        findViewById(R.id.project_actions).setOnClickListener(v -> showProjectActions());

        filter.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable s) {
                if (pane == Pane.FUNCTIONS) applyFilter();
            }
        });

        for (int title : Pane.TITLES) nav.addTab(nav.newTab().setText(title));
        uiSettings().applyInterface(nav);
        nav.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
            @Override public void onTabSelected(@NonNull TabLayout.Tab tab) {
                pane = tab.getPosition();
                model.rememberPane(pane);
                showPane();
            }

            @Override public void onTabUnselected(@NonNull TabLayout.Tab tab) {}

            // Tapping the current tab reloads it. The panes are views over analysis
            // that the rest of the app can change underneath them — clearing the
            // selection, for one — so a re-tap has to mean something.
            @Override public void onTabReselected(@NonNull TabLayout.Tab tab) { showPane(); }
        });

        graph.setOnNodeClickListener(node -> {
            if (node.address != -1) jumpTo(node.address,Pane.GRAPH);
        });
        return new Tabs();
    }

    /** The tabs as the rest of this class uses them. */
    private final class Tabs implements WorkspaceScreen {
        @Override public void replaced() { resetReplacedWorkspace(); }

        @Override public void open(@NonNull MintSession opened, @NonNull String name) {
            pendingAddress = model.selectedAddress();
            listingAddress = model.listingAddress();
            pane = Pane.valid(model.pane()) ? model.pane() : Pane.FUNCTIONS;
            loadFunctions();
        }

        @Override public void suspend(boolean edits) { advanceViewGeneration(); }

        @Override public void reload() {
            pendingAddress = selected == null ? -1 : selected.entry;
            // A second change can come before the list of the first one is read.
            if (!openFunctions.isEmpty()) pendingOpenFunctions = openEntries();
            openFunctions.clear();
            loadFunctions();
        }

        @Override public long address() { return listingAddress; }
        @Override public long function() { return selected == null ? NO_FUNCTION : selected.entry; }
        @Override public void goTo(long address) { jumpTo(address); }
        @Override public void goTo(long address, int target) { jumpTo(address, target); }
        @Override public void show(int target) { selectPane(target); }

        @Override public void showProgram(int target) {
            clearSelection();
            if (pane != target) selectPane(target);
        }

        @Override public boolean back() { return navigateBack(); }
        @Override public void log(@Nullable String message) { appendLog(message); }

        @Override public void update(boolean opening, boolean working) {
            findViewById(R.id.open_another).setEnabled(!opening);
            findViewById(R.id.project_actions).setEnabled(!opening);
            progress.setVisibility(working && !uiSettings().reduceMotion() ? View.VISIBLE : View.INVISIBLE);
        }

        @Override public void save(@NonNull Bundle out) {
            if (pendingOpenFunctions != null) out.putLongArray(STATE_OPEN_FUNCTIONS, pendingOpenFunctions);
            else if (!openFunctions.isEmpty()) out.putLongArray(STATE_OPEN_FUNCTIONS, openEntries());
        }

        private long[] openEntries() { return openFunctions.stream().mapToLong(row -> row.entry).toArray(); }
    }

    @Override
    public boolean dispatchKeyEvent(@NonNull KeyEvent event) {
        return screen.onKey(event) || super.dispatchKeyEvent(event);
    }

    @Override
    public boolean dispatchTouchEvent(@NonNull MotionEvent event) {
        final int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN) screen.onTouchDown(event);
        final boolean handled = super.dispatchTouchEvent(event);
        if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) screen.onTouchUp();
        return handled;
    }

    /** What the system lists when the user asks for the keys of the app. */
    @Override
    public void onProvideKeyboardShortcuts(@NonNull List<KeyboardShortcutGroup> data, @Nullable Menu menu, int deviceId) {
        super.onProvideKeyboardShortcuts(data, menu, deviceId);
        screen.listShortcuts(data);
    }

    /** Shows the open program in another look. Its analysis stays. */
    void chooseLook() {
        WorkspaceLook.choose(this, () -> {
            model.clearHistory();
            recreate();
        });
    }

    private void handleLaunchIntent(@Nullable Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        switch (intent.getAction()) {
            case Intent.ACTION_VIEW:
            case ACTION_CREATE:
                Uri uri = intent.getData();
                if (uri == null) uri = IntentCompat.getParcelableExtra(intent, EXTRA_INPUT, Uri.class);
                if (uri == null) return;
                if (!ACTION_CREATE.equals(intent.getAction())) {
                    open(uri, null);
                    break;
                }
                final String architecture = intent.getStringExtra(EXTRA_ARCHITECTURE);
                model.create(this, uri, intent.getStringExtra(EXTRA_NAME), architecture == null ? null : new RawImportConfig(
                        architecture, intent.getLongExtra(EXTRA_BASE, 0), intent.getLongExtra(EXTRA_ENTRY, 0)));
                break;
            case ACTION_PROJECT_FILE:
                final String file = intent.getStringExtra(EXTRA_NAME);
                if (file != null && ProjectFiles.isProjectName(file) && file.equals(new java.io.File(file).getName()))
                    model.openProjectFile(this, new java.io.File(Projects.folder, file));
                break;
            case ACTION_PROJECT:
                String id = intent.getStringExtra(EXTRA_ID);
                if (id != null) model.openSavedProject(this, id);
                break;
            case ACTION_LEARN:
                if (lesson != null) model.openLesson(this, lesson.id, lesson.asset);
                break;
            default:
                break;
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateBusy();
    }

    @Override
    protected void onPowerProfileChanged() {
        if (screen == null) return;
        // Only the tabs have this list.
        if (list != null) {
            RecyclerView.ItemAnimator animator = uiSettings().reduceMotion() ? null : listAnimator;
            if (list.getItemAnimator() != animator) list.setItemAnimator(animator);
        }
        updateBusy();
    }

    @Override
    protected boolean allowVisualRefresh() {
        // Recreating the activity cancels work owned by the current screen.
        return !paneBusy && pendingProjectTasks == 0 && searchCancel == null && scriptCancel == null && !sandboxPreparing && sandboxPlugin == null
                && model != null && !model.isOpening();
    }

    /** Switching panes clears paneBusy even when a project edit or export is still queued. */
    @androidx.annotation.MainThread
    private void submitProjectTask(Runnable task) {
        worker.execute(() -> {
            try {
                task.run();
            } finally {
                // This follows the task's result callback on the same main queue, even on failure.
                main.post(() -> {
                    if (--pendingProjectTasks == 0) retryVisualRefresh();
                });
            }
        });
        // Only count accepted submissions. Both counter updates run on the main thread.
        ++pendingProjectTasks;
    }

    private void addWideCode(ScrollView scroll, TextView view) {
        HorizontalScrollView wide = new HorizontalScrollView(this);
        wide.addView(view, ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        scroll.addView(wide);
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (model == null || level < TRIM_MEMORY_RUNNING_LOW) return;
        // UI_HIDDEN is also delivered when a document picker covers the app.
        model.trimMemory(level == TRIM_MEMORY_RUNNING_CRITICAL || level >= TRIM_MEMORY_MODERATE,
                getString(R.string.ws_low_memory));
    }

    @Override
    public void onLowMemory() {
        super.onLowMemory();
        if (model != null) model.trimMemory(true, getString(R.string.ws_low_memory));
    }

    @Override
    protected void onStop() {
        main.removeCallbacks(progressPoll);
        if (!isChangingConfigurations()) saveProject(false);
        super.onStop();
    }

    /** Writes the changes into the project file. When the user {@code asked}, it always answers. */
    void saveProject(boolean asked) {
        final String id = model.openedProjectId();
        if (session == null || id == null) return;
        if (ProjectStore.isLessonProject(id)) {
            if (asked) showProjectError(getString(R.string.project_lesson));
        } else if (Projects.allowed(this)) {
            Projects.save(model.storage(), id, (file, failure) -> {
                if (isDestroyed() || !id.equals(model.openedProjectId())) return;
                final String message = failure == null ? getString(R.string.project_saved, Projects.path(file))
                        : getString(R.string.project_save_failed, Projects.failure(id));
                final boolean news = !message.equals(model.projectFileMessage);
                model.projectFileMessage = message;
                if (asked || news) screen.log(message);
                if (asked || news && failure != null) android.widget.Toast.makeText(this, message, android.widget.Toast.LENGTH_LONG).show();
            });
        } else if (asked) {
            requestPermissions(new String[]{android.Manifest.permission.WRITE_EXTERNAL_STORAGE}, STORAGE_REQUEST);
        }
    }

    @Override
    public void onRequestPermissionsResult(int request, @NonNull String[] permissions, @NonNull int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request != STORAGE_REQUEST) return;
        if (Projects.allowed(this)) saveProject(true);
        else showProjectError(getString(R.string.project_folder_denied));
    }

    /** Gives the project with its analysis to another app. */
    void shareProject() {
        final String id = model.openedProjectId();
        if (session == null || id == null) return;
        if (ProjectStore.isLessonProject(id)) {
            showProjectError(getString(R.string.project_lesson));
            return;
        }
        busy(true);
        Projects.share(model.storage(), id, null, (uri, failure) -> {
            if (isDestroyed()) return;
            busy(false);
            if (failure == null) Projects.send(this, uri);
            else showProjectError(getString(R.string.project_save_failed, ProjectTransfer.saveMessage(this, failure)));
        });
    }

    @Override
    protected void onDestroy() {
        model.whenGivenAway(() -> {});
        main.removeCallbacks(progressPoll);
        screen.destroy();
        if (pseudoDiagnosticsDialog != null) pseudoDiagnosticsDialog.dismiss();
        showGuideOnOpen = false;
        if (learnGuide != null) learnGuide.dismiss();
        if (betaNotice != null && betaNotice.isShowing()) betaNotice.dismiss();
        betaNotice = null;
        super.onDestroy();
        if(sandboxCopyCancelled!=null)sandboxCopyCancelled.set(true);
        if (searchCancel != null) searchCancel.set(true);
        if (scriptCancel != null) scriptCancel.set(true);
        if(sandboxPlugin!=null){sandboxPlugin.close();sandboxPlugin=null;}
        // The ViewModel owns both the worker and native handle. onDestroy is also
        // the normal rotation callback, so closing either here loses the analysis.
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle out) {
        out.putInt("pane", model.pane());
        out.putLong("selected", model.selectedAddress());
        out.putLong("listing", model.listingAddress());
        out.putString(STATE_PROJECT, model.projectToRestore());
        out.putString(STATE_SOURCE_FILE, pendingSourceFile);
        out.putLong(STATE_SOURCE_ADDRESS, pendingSourceAddress);
        if(pendingRawImport!=null){out.putString("pendingRawArch",pendingRawImport.architecture);out.putLong("pendingRawBase",pendingRawImport.baseAddress);out.putLong("pendingRawEntry",pendingRawImport.entryAddress);}
        screen.save(out);
        super.onSaveInstanceState(out);
    }

    void returnToWelcome(boolean learn) {
        Intent intent = learn ? WelcomeActivity.learnCatalogIntent(this) : new Intent(this, WelcomeActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        startActivity(intent);
        finish();
    }

    private void configureLesson(boolean firstOpen) {
        Intent launch = getIntent();
        if (launch == null || !ACTION_LEARN.equals(launch.getAction())) return;
        lesson = LearnLesson.find(launch.getStringExtra(EXTRA_ID));
        if (lesson == null) return;
        showGuideOnOpen = firstOpen;
        learnGuide = new LearnGuide(this, lesson, look, new LearnGuide.Workspace() {
            @Override public void inspect(LearnLesson.Target target) {
                if (!isLessonActive()) return;
                switch (target) {
                    case REFERENCES -> showReferences(LearnLesson.PRACTICE_LABEL_ADDRESS);
                    case CALL_GRAPH -> screen.showProgram(Pane.GRAPH);
                    case HELPER_DISASM -> screen.goTo(lesson.helperEntry, Pane.DISASM);
                    default -> {
                        if (target == LearnLesson.Target.FUNCTIONS && filter != null) filter.setText("");
                        screen.goTo(lesson.entry, target.pane);
                    }
                }
            }

            @Override public void openPatchEditor() {
                if (!isLessonActive() || lesson.expectedPatch == null) return;
                screen.goTo(lesson.patchAddress, Pane.DISASM);
                promptAssembly(lesson.patchAddress);
            }

            @Override public void checkPatch(java.util.function.Consumer<Boolean> result) {
                if (!isLessonActive() || lesson.expectedPatch == null) {
                    result.accept(null);
                    return;
                }
                MintSession active = session;
                worker.execute(() -> {
                    Boolean matches;
                    try {
                        matches = lesson.expectedPatch.equals(active.patchReviewBytes(lesson.patchAddress, 4));
                    } catch (RuntimeException error) {
                        matches = null;
                    }
                    Boolean checked = matches;
                    main.post(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            result.accept(active == session && isLessonActive() ? checked : null);
                        }
                    });
                });
            }

            @Override public void returnToCatalog() {
                returnToWelcome(true);
            }
        });
        findViewById(R.id.learn_guide).setOnClickListener(view -> {
            if (isLessonActive()) learnGuide.show();
        });
        findViewById(R.id.learn_step_next).setOnClickListener(view -> {
            if (isLessonActive()) learnGuide.advance();
        });
    }

    private boolean isLessonActive() {
        java.io.File binary = model.binaryFile();
        return lesson != null && session != null && session == model.session() && binary != null
                && ProjectStore.lessonProjectId(lesson.id).equals(binary.getParentFile().getName());
    }

    /** The functions are on the screen, so a lesson can point at them. */
    void offerLesson() {
        learnControls.setVisibility(isLessonActive() ? View.VISIBLE : View.GONE);
        showInitialLessonGuide();
    }

    private void showInitialLessonGuide() {
        if (!showGuideOnOpen || isFinishing() || isDestroyed() || !isLessonActive()
                || learnControls.getVisibility() != View.VISIBLE
                || (betaNotice != null && betaNotice.isShowing())) return;
        showGuideOnOpen = false;
        learnGuide.show();
    }

    private static final String FEEDBACK_EMAIL = "cybercraftstudiopro@gmail.com";

    /**
     * Tells the user this build is a beta, once per version.
     *
     * <p>Keyed on the version name rather than a plain flag, so the notice comes
     * back after an update — what is and is not working changes between builds, and
     * a notice shown once ever would go stale immediately.
     *
     * <p>Marked as seen only when the user actually acts on it. A dialog dismissed
     * because the activity was recreated — a rotation — has not been read, so it is
     * shown again; that is why this listens for cancel rather than dismiss.
     */
    private void showBetaNoticeOnce() {
        final String version = versionName();
        final SharedPreferences prefs = getSharedPreferences("mint", MODE_PRIVATE);
        if (version.equals(prefs.getString("beta_notice_seen", null))) return;

        final Runnable remember = () ->
                prefs.edit().putString("beta_notice_seen", version).apply();

        betaNotice = new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(R.string.beta_title)
                .setMessage(getString(R.string.beta_message, FEEDBACK_EMAIL))
                .setPositiveButton(R.string.beta_ok, (d, which) -> remember.run())
                .setNeutralButton(R.string.beta_feedback, (d, which) -> {
                    remember.run();
                    composeFeedback(version);
                })
                .setOnCancelListener(d -> remember.run())
                .show();
        betaNotice.setOnDismissListener(dialog -> main.post(this::showInitialLessonGuide));
    }

    /**
     * Opens an email draft. Deliberately a draft and not a send: the message is the
     * user's, so they get to see and change it before it goes anywhere.
     */
    void composeFeedback(@NonNull String version) {
        Intent mail = new Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:"));
        mail.putExtra(Intent.EXTRA_EMAIL, new String[]{FEEDBACK_EMAIL});
        mail.putExtra(Intent.EXTRA_SUBJECT, getString(R.string.beta_subject, version));
        try {
            startActivity(mail);
        } catch (android.content.ActivityNotFoundException e) {
            // A device with no mail client still needs the address, so it goes to the
            // log pane where it can be read and copied.
            screen.log(getString(R.string.beta_no_mail, FEEDBACK_EMAIL));
            screen.show(Pane.LOG);
        }
    }

    @NonNull
    String versionName() {
        try {
            return String.valueOf(getPackageManager()
                    .getPackageInfo(getPackageName(), 0).versionName);
        } catch (android.content.pm.PackageManager.NameNotFoundException e) {
            return "unknown";
        }
    }

    /**
     * Shows the bundled third-party notices.
     *
     * <p>Not decoration. Capstone is BSD-3-Clause, which requires its copyright
     * notice and disclaimer to be reproduced in the materials distributed with a
     * binary form. Shipping the compiled disassembler with the notice only present
     * in the source tree would not satisfy that, because nobody receiving the app
     * ever sees the source tree.
     */
    void showLicences() {
        String text;
        try (java.io.InputStream in =
                     getResources().openRawResource(R.raw.third_party_licenses)) {
            java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int read;
            while ((read = in.read(chunk)) > 0) buffer.write(chunk, 0, read);
            text = buffer.toString("UTF-8");
        } catch (java.io.IOException e) {
            text = "Could not read the bundled licences: " + e.getMessage();
        }
        TextView view = new TextView(this);
        view.setText(text);
        uiSettings().applyCode(view);
        view.setTextIsSelectable(true);
        final int padding = Math.round(16 * getResources().getDisplayMetrics().density);
        view.setPadding(padding, padding, padding, padding);
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.addView(view);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(R.string.licences)
                .setView(scroll)
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    // ------------------------------------------------------------------ opening

    /** Nothing is open, so the way back to the projects is the useful one. */
    private void showOpenFailure(@NonNull String reason) {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.project_open_failed)
                .setMessage(reason.contains(UNKNOWN_FORMAT) ? getString(R.string.project_unknown_format) : reason)
                .setPositiveButton(R.string.project_back_to_list, (dialog, button) -> returnToWelcome(false))
                .setNegativeButton(R.string.project_stay, null).show();
    }

    void pickFile() {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_import_title)
                .setItems(new String[]{getString(R.string.ws_import_auto), getString(R.string.ws_import_raw), getString(R.string.ws_import_archive), getString(R.string.ws_import_macho)},(d,which) -> {
                    if(which==0){pendingRawImport=null;launchFilePicker();}
                    else if(which==1)promptRawImport();
                    else if(which==2)pickDocument(PROJECT_OPEN_REQUEST);
                    else new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_macho_arch).setItems(new String[]{"AArch64", "x86-64", "x86-32", "ARM"},(dialog,index)->{
                        pendingRawImport=RawImportConfig.machOSlice(new String[]{"aarch64","x86-64","x86-32","arm"}[index]);launchFilePicker();
                    }).show();
                }).show();
    }

    private void promptRawImport() {
        final com.ccs.mint.core.RawArchitecture[] architectures;
        try { architectures = MintSession.rawArchitectures(); RawImportConfig.installArchitectures(architectures); }
        catch (RuntimeException | LinkageError error) { showProjectError(getString(R.string.ws_decoder_error, error.getMessage())); return; }
        final String[] labels = new String[architectures.length];
        for (int i = 0; i < labels.length; ++i) labels[i] = NewProjectDialog.label(architectures[i]);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_raw_arch)
                .setItems(labels,(d,which) -> {
                    LinearLayout form=new LinearLayout(this);form.setOrientation(LinearLayout.VERTICAL);
                    EditText base=new EditText(this),entry=new EditText(this);
                    base.setHint(R.string.ws_base_hex);base.setText("0x1000");entry.setHint(R.string.ws_entry_hex);entry.setText("0x1000");form.addView(base);form.addView(entry);
                    android.widget.CheckBox bigEndian=new android.widget.CheckBox(this);bigEndian.setText(R.string.ws_big_endian);bigEndian.setVisibility(architectures[which].id.equals("aarch64")?android.view.View.VISIBLE:android.view.View.GONE);form.addView(bigEndian);
                    new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_raw_mapping).setView(form)
                            .setPositiveButton(R.string.ws_choose_file,(dialog,w) -> {
                                try{pendingRawImport=RawImportConfig.fromHex(architectures[which].id+(bigEndian.isChecked()?":be":""),base.getText().toString(),entry.getText().toString());launchFilePicker();}
                                catch(IllegalArgumentException e){showProjectError(e.getMessage());}
                            }).setNegativeButton(android.R.string.cancel,null).show();
                }).show();
    }

    private void launchFilePicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, OPEN_REQUEST);
    }

    @Override
    protected void onActivityResult(int request, int result, @Nullable Intent data) {
        super.onActivityResult(request, result, data);
        if (request == OPEN_REQUEST && result == Activity.RESULT_OK
                && data != null && data.getData() != null) {
            open(data.getData(),pendingRawImport);
            pendingRawImport=null;
        }
        if(request==EXPORT_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)exportPatchedTo(data.getData());
        if (request == REVIEWED_PATCH_EXPORT_REQUEST) {
            PatchReview review = model.pendingReviewedExport;
            model.pendingReviewedExport = null;
            if (result == Activity.RESULT_OK && data != null && data.getData() != null) {
                if (review == null) showProjectError(getString(R.string.patch_review_expired));
                else exportPatchedTo(data.getData(), review);
            }
        }
        if (request == PSEUDO_C_EXPORT_REQUEST) {
            final String report = model.pendingPseudoCExport;
            model.pendingPseudoCExport = null;
            if (result == Activity.RESULT_OK && data != null && data.getData() != null)
                writePseudoCReport(data.getData(), report);
        }
        if(request==SCRIPT_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)openScript(data.getData());
        if(request==COMPARISON_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)openComparison(data.getData());
        if(request==PLUGIN_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)openNativePlugin(data.getData());
        if(request==SANDBOX_PLUGIN_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)openIsolatedPlugin(data.getData());
        if(request==LIBRARY_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)openLibrary(data.getData());
        if(request==TRACKING_SAVE_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)trackingDocument(data.getData(),true);
        if(request==TRACKING_LOAD_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)trackingDocument(data.getData(),false);
        if(request==PROJECT_SAVE_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)exportProjectTo(data.getData());
        if(request==PROJECT_OPEN_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null) {
            model.importProjectArchive(this, data.getData());
        }
        if (request == SOURCE_FOLDER_REQUEST) {
            String file = pendingSourceFile;
            pendingSourceFile = null;
            if (result == Activity.RESULT_OK && data != null && data.getData() != null && file != null)
                adoptSourceFolder(data.getData(), file, pendingSourceAddress);
        }
        if(request==DEBUG_IMPORT_REQUEST && result==Activity.RESULT_OK && data!=null && data.getData()!=null)importExternalDebug(data.getData());
    }

    private void open(@NonNull Uri uri,@Nullable RawImportConfig config) {
        model.open(this, uri,config);
    }

    private void resetReplacedWorkspace() {
        advanceViewGeneration();
        learnControls.setVisibility(View.GONE);
        sourceListing = null;
        restoreSourceScroll = null;
        reverseListing = null;
        restoreListingScroll = null;
        selected = null;
        pendingAddress = -1;
        functions.clear();
        visible.clear();
        adapter.submit(new ArrayList<>());
        graph.setNodes(new ArrayList<>());
        openFunctions.clear();
        pendingOpenFunctions = null;
        updateSelectionChip();
    }

    private void onOpened(@Nullable String name) {
        session = model.session();
        if (session == null) return;
        // Also runs after rotation, when the new view hierarchy was inflated with
        // content=gone and no click has happened in this Activity instance.
        empty.setVisibility(View.GONE);
        content.setVisibility(View.VISIBLE);
        final String program = name == null ? getString(R.string.ws_binary) : name.substring(name.lastIndexOf('/') + 1);
        title.setText(program);
        screen.log(session.imageSummary());
        screen.log(session.warnings());
        screen.open(session, program);
        loadSupport(session);
        saveProject(false);
    }

    /**
     * The matrix cell of the file that just opened, in the status line and the log.
     *
     * <p>Runs on the worker because it reads the image summary and the memory map;
     * the two native strings are cheap, but they still belong off the UI thread.
     * The row can be missing for a plugin decoder, and that is a cell of its own.
     */
    private void loadSupport(@NonNull MintSession active) {
        final RawImportConfig config = model.rawConfig();
        worker.execute(() -> {
            String line;
            String details;
            SupportMatrix.Row listed;
            try {
                SupportMatrix matrix = SupportMatrix.load(getApplicationContext());
                String format;
                String isa;
                String order;
                if (config != null && !config.machOSlice) {
                    // Raw imports have no container to read the triple from.
                    format = "raw";
                    isa = config.decoderId();
                    order = config.bigEndian ? "big" : "little";
                } else {
                    format = null;
                    isa = null;
                    order = null;
                    for (String row : active.imageSummary().split("\n")) {
                        if (row.startsWith("format=")) format = row.substring("format=".length());
                        else if (row.startsWith("arch=")) isa = row.substring("arch=".length());
                    }
                    for (String row : active.memoryBlocks().split("\n")) {
                        if (row.startsWith("Data byte order: ")) {
                            order = row.startsWith("Data byte order: big") ? "big" : "little";
                        }
                    }
                }
                SupportMatrix.Row cell = matrix.resolve(format, isa, order);
                line = SupportMatrix.statusLine(cell, format, isa, null);
                details = matrix.details(cell);
                listed = cell;
            } catch (Exception | LinkageError failure) {
                final String reason = String.valueOf(failure.getMessage());
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed() || active != session) return;
                    supportStatus.setText(getString(R.string.ws_support_unavailable, reason));
                    supportStatus.setVisibility(View.VISIBLE);
                });
                return;
            }
            final String shown = line;
            final String full = details;
            final SupportMatrix.Row found = listed;
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || active != session) return;
                supportStatus.setText(getString(R.string.ws_support_status, shown));
                supportStatus.setContentDescription(getString(R.string.ws_support_open, shown));
                supportStatus.setVisibility(View.VISIBLE);
                supportDetails = full;
                updateBusy();
                screen.logSupport(getString(R.string.ws_support_log, shown), full, found);
            });
        });
    }

    void showSupportDetails() {
        if (supportDetails == null || supportDetails.isEmpty()) return;
        androidx.appcompat.app.AlertDialog dialog =
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                        .setTitle(R.string.ws_support_title)
                        .setMessage(supportDetails)
                        .setPositiveButton(R.string.ws_close, null)
                        .create();
        dialog.show();
    }

    private void loadFunctions() {
        busy(true);
        MintSession active = session;
        worker.execute(() -> {
            final List<FunctionRow> rows = new ArrayList<>();
            String error = null;
            try {
                if (active == null) return;
                int total = active.functionCount();
                long[] entry = new long[PAGE];
                int[] size = new int[PAGE];
                int[] blocks = new int[PAGE];
                int[] instructions = new int[PAGE];
                int[] flags = new int[PAGE];
                String[] names = new String[PAGE];
                for (int offset = 0; offset < total; offset += PAGE) {
                    int got = active.functions(offset, PAGE, entry, size, blocks,
                            instructions, flags, names);
                    if (got <= 0) break;
                    for (int i = 0; i < got; i++) {
                        FunctionRow row = new FunctionRow();
                        row.entry = entry[i];
                        row.size = size[i];
                        row.instructions = instructions[i];
                        row.name = names[i];
                        rows.add(row);
                    }
                }
            } catch (RuntimeException e) {
                error = getString(R.string.ws_functions_failed, e.getMessage());
            }
            final String failure = error;
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || session == null || active != session) return;
                busy(false);
                appendLog(failure);
                functions.clear();
                functions.addAll(rows);
                // selectPane renders the function table only if it is actually visible.
                visible.clear();
                restoreOpenFunctions();
                selected = null;
                if (pendingAddress != -1) {
                    FunctionRow restored = findFunction(pendingAddress);
                    if (restored != null) {
                        selected = restored;
                        if (!openFunctions.contains(restored)) openFunctions.add(restored);
                        if (listingAddress == 0) listingAddress = restored.entry;
                    }
                }
                model.rememberSelection(selected==null?-1:selected.entry,listingAddress);
                updateSelectionChip();
                selectPane(pane);
                offerLesson();
            });
        });
    }

    // -------------------------------------------------------------------- panes

    /** A theme or font change rebuilds this screen. Rebind tabs to the new rows in their old order. */
    private void restoreOpenFunctions() {
        if (pendingOpenFunctions == null) return;
        android.util.LongSparseArray<FunctionRow> wanted = new android.util.LongSparseArray<>();
        for (long entry : pendingOpenFunctions) wanted.put(entry, null);
        for (FunctionRow row : functions) {
            int index = wanted.indexOfKey(row.entry);
            if (index >= 0) wanted.setValueAt(index, row);
        }
        for (long entry : pendingOpenFunctions) {
            FunctionRow row = wanted.get(entry);
            if (row != null) {
                openFunctions.add(row);
                wanted.remove(entry);
            }
        }
        pendingOpenFunctions = null;
    }

    /**
     * Moves to a pane. Selecting the tab is what normally drives this, so the
     * already-selected case has to be handled by hand: {@code Tab.select()} is a
     * no-op when the tab is current, and callers use this to mean "show me that
     * pane's content now", not "change tabs if it happens to be a different one".
     */
    private void selectPane(int target) {
        if (!Pane.valid(target)) return;
        final TabLayout.Tab tab = nav.getTabAt(target);
        if (tab == null) return;
        if (nav.getSelectedTabPosition() == target) {
            pane = target;
            model.rememberPane(pane);
            showPane();
        } else {
            tab.select();
        }
    }

    /**
     * Leaves the function and goes back to the program.
     *
     * <p>Without this the only way out of a function is to pick a different one, so
     * the whole-program views become unreachable the moment anything is opened.
     */
    private void clearSelection() {
        openFunctions.clear();
        selected = null;
        pendingAddress = -1;
        listingAddress = 0;
        model.rememberWorkspace(-1, 0, pane);
        history.clear();
        updateSelectionChip();
        showPane();
    }

    /**
     * Rebuilds the row of open functions.
     *
     * <p>Rebuilt wholesale rather than diffed: the row holds a handful of chips, and
     * a diff would be more code than the thing it saves.
     */
    private void updateSelectionChip() {
        openScroll.setVisibility(openFunctions.isEmpty() ? View.GONE : View.VISIBLE);
        ((ChipGroup) openChips).removeAllViews();
        for (final FunctionRow row : new ArrayList<>(openFunctions)) {
            final Chip chip = new Chip(this);
            chip.setText(row.label());
            uiSettings().applyInterface(chip);
            chip.setCheckable(true);
            chip.setChecked(row == selected);
            chip.setCloseIconVisible(true);
            chip.setCloseIconContentDescription(getString(R.string.clear_function));
            chip.setOnClickListener(v -> switchTo(row));
            chip.setOnCloseIconClickListener(v -> closeFunction(row));
            ((ChipGroup) openChips).addView(chip);
        }
        subtitle.setText(functions.isEmpty() ? "" : getResources().getQuantityString(R.plurals.ws_function_count, functions.size(), functions.size()));
    }

    /** Makes an already-open function the current one, keeping the pane. */
    private void switchTo(@NonNull FunctionRow row) {
        if (row == selected) return;
        history.push(row.entry);
        selected = row;
        listingAddress = row.entry;
        pendingAddress = row.entry;
        model.rememberSelection(row.entry, listingAddress);
        updateSelectionChip();
        showPane();
    }

    /**
     * Closes one function. The neighbour takes over rather than dropping to the
     * program view, because closing one of several open functions is not a request
     * to stop looking at functions.
     */
    private void closeFunction(@NonNull FunctionRow row) {
        final int at = openFunctions.indexOf(row);
        if (at < 0) return;
        openFunctions.remove(at);
        if (selected == row) {
            selected = openFunctions.isEmpty()
                    ? null
                    : openFunctions.get(Math.min(at, openFunctions.size() - 1));
            listingAddress = selected == null ? 0 : selected.entry;
            pendingAddress = selected == null ? -1 : selected.entry;
            model.rememberSelection(pendingAddress, listingAddress);
            if (selected == null) history.clear();
            else history.push(selected.entry);
        }
        updateSelectionChip();
        showPane();
    }

    /**
     * Renders the pane.
     *
     * <p>Every pane has a whole-program form and a per-function form, and which one
     * runs is decided by whether anything is selected. It used to say "Pick a
     * function first" instead, which is a dead end: the program has plenty to show
     * before a function is chosen, and refusing to show it makes the app look
     * broken rather than unselected.
     */
    private void showPane() {
        advanceViewGeneration();
        if (pane != Pane.DISASM || selected == null ||
                (sourceListing != null && selected.entry != sourceListing.entry)) sourceListing = null;
        if (pane != Pane.C) restoreSourceScroll = null;
        if (pane != reversePane && (pane != Pane.DISASM || sourceListing == null)) reverseListing = null;
        if (pane != Pane.DISASM) restoreListingScroll = null;
        if(session!=null)busy(false);
        final boolean isList = pane == Pane.FUNCTIONS || pane == Pane.DISASM;
        list.setVisibility(isList ? View.VISIBLE : View.GONE);
        textScroll.setVisibility(isList || pane == Pane.GRAPH ? View.GONE : View.VISIBLE);
        graph.setVisibility(pane == Pane.GRAPH ? View.VISIBLE : View.GONE);
        filter.setVisibility(pane == Pane.FUNCTIONS ? View.VISIBLE : View.GONE);

        if (pane == Pane.LOG) {
            text.setText(log.isEmpty() ? getString(R.string.ws_log_empty) : log);
            return;
        }
        if (session == null) {
            adapter.submit(new ArrayList<>());
            graph.setNodes(new ArrayList<>());
            text.setText("");
            return;
        }
        switch (pane) {
            case Pane.FUNCTIONS:
                applyFilter();
                break;
            case Pane.DISASM:
                loadListing(selected);
                break;
            case Pane.GRAPH:
                if (selected == null) loadCallGraph(); else loadGraph(selected);
                break;
            // Each pane's whole-program form has to be its own view. Routing three of
            // them to one overview meant three tabs showing byte-identical text,
            // which reads as broken for the same reason "Pick a function first" did.
            case Pane.IR:
                if (selected == null) loadProgramText(Program.COVERAGE);
                else loadText(selected, true);
                break;
            case Pane.C:
                if (selected == null) loadProgramText(Program.PROTOTYPES);
                else loadText(selected, false);
                break;
            case Pane.WRITES:
                if (selected == null) loadProgramText(Program.WRITES);
                else loadWriteMap(selected);
                break;
            // Strings work either way: the whole image, or narrowed to what one
            // function refers to. Making them resolvable inside pseudo-C is not the
            // same as making them readable, and reading the strings is the first
            // thing anyone does to a binary they do not know.
            case Pane.STRINGS:
                loadStrings(selected);
                break;
            // Xrefs are inherently about one function, so this is the one pane with
            // no whole-program form — the call graph in the CFG pane already is it.
            case Pane.XREFS:
                if (selected == null) {
                    text.setText(getString(R.string.xrefs_hint));
                } else {
                    loadXrefs(selected);
                }
                break;
            default:
                break;
        }
    }

    private void applyFilter() {
        String query = filter.getText().toString().trim().toLowerCase(Locale.US);
        visible.clear();
        for (FunctionRow row : functions) {
            if (query.isEmpty() || row.label().toLowerCase(Locale.US).contains(query)
                    || Long.toHexString(row.entry).contains(query)) {
                visible.add(row);
            }
        }
        List<Line> lines = new ArrayList<>(visible.size());
        for (FunctionRow row : visible) {
            lines.add(new Line(String.format(Locale.US, "%08x  %s", row.entry, row.label()),
                    getResources().getQuantityString(R.plurals.ws_instruction_count, row.instructions, row.instructions), -1, row));
        }
        adapter.submit(lines);
        subtitle.setText(query.isEmpty()
                ? getResources().getQuantityString(R.plurals.ws_function_count, functions.size(), functions.size())
                : getString(R.string.ws_function_filter, visible.size(), functions.size()));
    }

    /** A shared pager stays visible above either pane, including at the last page. */
    private void showPages(@Nullable String status, @Nullable Runnable previous, @Nullable Runnable next) {
        View bar = findViewById(R.id.workspace_pages);
        bar.setVisibility(status == null ? View.GONE : View.VISIBLE);
        ((TextView) bar.findViewById(R.id.page_status)).setText(status);
        bindPageButton(bar.findViewById(R.id.page_previous), previous, next != null);
        bindPageButton(bar.findViewById(R.id.page_next), next, previous != null);
    }

    private void bindPageButton(View button, @Nullable Runnable action, boolean paired) {
        button.setVisibility(action != null || paired ? View.VISIBLE : View.GONE);
        button.setEnabled(action != null);
        button.setOnClickListener(action == null ? null : v -> {
            advanceViewGeneration();
            action.run();
        });
    }

    private void loadListing(@Nullable FunctionRow function) {
        final android.os.Parcelable scroll = restoreListingScroll;
        restoreListingScroll = null;
        final long start;
        final long stop;
        final SourceListing range = sourceListing;
        if (range != null) {
            start = range.start;
            stop = range.end;
        } else if (function == null) {
            start = listingAddress;
            stop = -1; // unsigned address-space limit
        } else {
            stop = function.entry + Math.max(1, function.size);
            start = Long.compareUnsigned(listingAddress, function.entry) >= 0
                    && Long.compareUnsigned(listingAddress, stop) < 0 ? listingAddress : function.entry;
        }
        List<Long> starts = new ArrayList<>();
        starts.add(start);
        loadListingPage(starts, stop, range, scroll);
    }

    private void loadListingPage(List<Long> starts, long stop, @Nullable SourceListing range,
                                 @Nullable android.os.Parcelable scroll) {
        busy(true);
        final MintSession active = session;
        final long requestGeneration = viewGeneration;
        final long start = starts.get(starts.size() - 1);
        worker.execute(() -> {
            final List<Line> lines = new ArrayList<>();
            WorkspacePages.Listing result;
            try {
                if (active == null) return;
                if (range != null) {
                    lines.add(new Line(getString(R.string.ws_pseudo_source_range, range.start, range.end), null, -1, null));
                }
                int limit = WorkspacePages.LISTING_ROWS + 1;
                long[] address = new long[limit];
                long[] target = new long[limit];
                String[] body = new String[limit];
                String[] comment = new String[limit];
                int got = active.listing(start, limit, address, new int[limit], new int[limit], target, body, comment);
                result = WorkspacePages.listing(address, got, stop);
                for (int i = 0; i < result.count(); i++) {
                    lines.add(new Line(String.format(Locale.US, "%08x  %s", address[i],
                            body[i] == null ? "" : body[i].trim()),
                            comment[i] == null || comment[i].isEmpty() ? null : "; " + comment[i],
                            target[i], null));
                }
            } catch (RuntimeException e) {
                lines.add(new Line(getString(R.string.page_listing_failed, e.getMessage()), null, -1, null));
                result = new WorkspacePages.Listing(0, null);
            }
            final WorkspacePages.Listing page = result;
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || active != session || requestGeneration != viewGeneration) return;
                busy(false);
                adapter.submit(lines);
                if (scroll != null && list.getLayoutManager() != null)
                    list.getLayoutManager().onRestoreInstanceState(scroll);
                else list.scrollToPosition(0);
                if (starts.size() == 1 && page.next() == null) return;
                showPages(getString(R.string.page_listing, starts.size(), page.count()),
                        starts.size() <= 1 ? null : () -> {
                            starts.remove(starts.size() - 1);
                            loadListingPage(starts, stop, range, null);
                        },
                        page.next() == null ? null : () -> {
                            starts.add(page.next());
                            loadListingPage(starts, stop, range, null);
                        });
            });
        });
    }

    /** Who calls the selected function, and what it calls. */
    private void loadXrefs(@NonNull FunctionRow function) {
        adapter.submit(new ArrayList<>());
        text.setText("");
        busy(true);
        final MintSession active = session;
        final long requestGeneration = viewGeneration;
        worker.execute(() -> {
            String body;
            try {
                if (active == null) throw new IllegalStateException("session is closed");
                body = active.xrefs(function.entry);
            } catch (RuntimeException e) {
                body = getString(R.string.ws_xrefs_failed, e.getMessage());
            }
            final CharSequence result = highlighter.code(
                    body == null || body.isEmpty() ? getString(R.string.ws_no_output) : body);
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || active != session || requestGeneration != viewGeneration) return;
                busy(false);
                text.setText(linkedCode(result));
            });
        });
    }

    /** The image's strings, or just the ones {@code function} refers to. */
    private void loadStrings(@Nullable FunctionRow function) {
        adapter.submit(new ArrayList<>());
        text.setText("");
        busy(true);
        final MintSession active = session;
        final long requestGeneration = viewGeneration;
        final long scope = function == null ? 0 : function.entry;
        worker.execute(() -> {
            String body;
            try {
                if (active == null) throw new IllegalStateException("session is closed");
                body = active.strings(scope);
            } catch (RuntimeException e) {
                body = getString(R.string.ws_strings_failed, e.getMessage());
            }
            final CharSequence result = highlighter.code(
                    body == null || body.isEmpty() ? getString(R.string.ws_no_output) : body);
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || active != session || requestGeneration != viewGeneration) return;
                busy(false);
                text.setText(result);
            });
        });
    }

    /** Which whole-program report a pane asks for when nothing is selected. */
    private enum Program { COVERAGE, PROTOTYPES, WRITES }

    /**
     * The whole-program view for the IR, pseudo-C and Writes panes.
     *
     * <p>Three reports rather than one, because a pane that shows what two other
     * panes already show may as well be empty. Coverage answers how much of the
     * program became real IR, prototypes are the program as a C header, and the
     * write summary is what it modifies.
     *
     * <p>Coverage and the write summary share one native pass, so whichever is
     * opened first pays for it. Prototypes have their own, because a signature costs
     * a full decompilation and folding that in would make the cheap two wait.
     */
    private void loadProgramText(@NonNull Program report) {
        adapter.submit(new ArrayList<>());
        text.setText("");
        busy(true);
        final MintSession active = session;
        final long requestGeneration = viewGeneration;
        worker.execute(() -> {
            String body;
            try {
                if (active == null) throw new IllegalStateException("session is closed");
                switch (report) {
                    case PROTOTYPES: body = active.programPrototypes(); break;
                    case WRITES: body = active.programWrites(); break;
                    default: body = active.programCoverage(); break;
                }
            } catch (RuntimeException e) {
                body = getString(R.string.ws_general_report_failed, e.getMessage());
            }
            final CharSequence result = highlighter.code(
                    body == null || body.isEmpty() ? getString(R.string.ws_no_output) : body);
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || active != session || requestGeneration != viewGeneration) return;
                busy(false);
                text.setText(result);
            });
        });
    }

    private void loadCallGraph() {
        loadGraphPage(null, 0, null, null);
    }

    private void loadGraph(@NonNull FunctionRow function) {
        final Long requested = revealAddress;
        revealAddress = null;
        loadGraphPage(function, 0, requested, null);
    }

    /** Keep the native report only while paging this graph. A new view generation drops the callbacks. */
    private void loadGraphPage(@Nullable FunctionRow function, int page, @Nullable Long requested,
                               @Nullable String previousReport) {
        busy(true);
        final MintSession active = session;
        final long generation = viewGeneration;
        final boolean cfg = function != null;
        Long address = requested;
        if (cfg && previousReport == null && address == null && listingAddress != function.entry)
            address = listingAddress;
        final Long focus = address;
        worker.execute(() -> {
            if (active == null) return;
            final WorkspacePages.Graph window;
            final String report;
            try {
                report = previousReport != null ? previousReport
                        : cfg ? active.cfg(function.entry) : active.callGraph();
                window = WorkspacePages.graph(report, cfg, page, focus);
            } catch (RuntimeException e) {
                String failure = getString(cfg ? R.string.ws_cfg_failed : R.string.ws_calls_failed, e.getMessage());
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed() || active != session || generation != viewGeneration) return;
                    busy(false);
                    graph.setNodes(null);
                    appendLog(failure);
                    showPages(failure, null, null);
                });
                return;
            }
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || active != session || generation != viewGeneration) return;
                busy(false);
                List<GraphView.Node> nodes = new ArrayList<>(window.rows().size());
                for (WorkspacePages.Row row : window.rows()) {
                    String label = cfg ? "B" + row.id() + "  " + Long.toHexString(row.start()) + "-" + Long.toHexString(row.end())
                            : row.id() < functions.size() ? functions.get(row.id()).label() : "sub_" + Long.toHexString(row.start());
                    GraphView.Node node = new GraphView.Node(row.id(), label);
                    node.address = row.start();
                    node.successors.addAll(row.successors());
                    nodes.add(node);
                }
                graph.setNodes(nodes);
                if (nodes.isEmpty()) {
                    String reason = getString(cfg ? R.string.page_cfg_empty : R.string.call_graph_empty);
                    appendLog(reason);
                    showPages(reason, null, null);
                    return;
                }
                int end = window.first() + nodes.size();
                if (nodes.size() < window.total() || window.omittedEdges() > 0) {
                    int index = window.first() / WorkspacePages.GRAPH_NODES;
                    String message = window.omittedEdges() > 0
                            ? getString(R.string.page_graph_filtered, window.first() + 1, end, window.total(), window.omittedEdges())
                            : getString(R.string.page_graph, window.first() + 1, end, window.total());
                    showPages(message,
                            index == 0 ? null : () -> loadGraphPage(function, index - 1, null, report),
                            end == window.total() ? null : () -> loadGraphPage(function, index + 1, null, report));
                }
                if (!window.matches().isEmpty()) graph.focus(window.matches().get(0));
                if (requested == null) return;
                String ids = window.matches().toString().replace("[", "").replace("]", "")
                        + (window.moreMatches() ? "…" : "");
                android.widget.Toast.makeText(this, ids.isEmpty() ? getString(R.string.ws_cfg_no_mapping)
                        : getString(R.string.ws_cfg_blocks, ids), android.widget.Toast.LENGTH_SHORT).show();
            });
        });
    }

    private void loadText(@NonNull FunctionRow function, boolean ir) {
        final Long requestedAnchor = revealAddress;
        revealAddress = null;
        busy(true);
        text.setText("");
        MintSession active = session;
        final long requestGeneration = viewGeneration;
        worker.execute(() -> {
            String body;
            String anchors = "";
            MintSession.DecompileView details = null;
            try {
                if (active == null) throw new IllegalStateException("session is closed");
                if (ir) body = active.functionIr(function.entry);
                else {
                    final MintSession.DecompileView view = active.decompileResult(function.entry);
                    final int headerEnd = view.report.indexOf('\n');
                    body = headerEnd < 0 ? view.report
                            : decompileStatusLine(view.status, view.scope) + view.report.substring(headerEnd);
                    anchors = view.anchors;
                    details = view;
                }
            } catch (RuntimeException e) {
                body = getString(R.string.ws_decompile_failed, e.getMessage());
                if (!ir) body = decompileStatusLine(MintSession.DecompilationStatus.ERROR,
                        new MintSession.CompletenessScope("decompile", "unlisted", "unlisted", "unlisted"))
                        + "\n" + body;
            }
            final CharSequence result = highlighter.code(
                    body == null || body.isEmpty() ? getString(R.string.ws_no_output) : body);
            final String sourceAnchors = anchors;
            final MintSession.DecompileView diagnostics = details;
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || active != session || requestGeneration != viewGeneration) return;
                busy(false);
                final CharSequence linked = linkedCode(result);
                text.setText(ir ? linked : linkedSourceRanges(linked, sourceAnchors, function.entry));
                if (diagnostics != null && diagnostics.status != MintSession.DecompilationStatus.COMPLETE
                        && !diagnostics.diagnostics.isEmpty()) {
                    pseudoDiagnostics.setText(diagnostics.status == MintSession.DecompilationStatus.PARTIAL
                            ? R.string.ws_decompile_why_partial : R.string.ws_decompile_details);
                    pseudoDiagnostics.setOnClickListener(view -> showPseudoDiagnostics(diagnostics,
                            () -> isCurrentPseudoC(active, requestGeneration, function.entry),
                            item -> openPseudoCListing(function.entry, item.address, item.instructionEnd)));
                    pseudoDiagnostics.setVisibility(View.VISIBLE);
                }
                if (requestedAnchor != null) revealLines(ir
                        ? com.ccs.mint.core.SourceMap.irLines(linked.toString(), requestedAnchor)
                        : com.ccs.mint.core.SourceMap.parse(sourceAnchors).linesFor(requestedAnchor), ir, requestGeneration);
                final SourceListing restore = restoreSourceScroll;
                restoreSourceScroll = null;
                if (!ir && restore != null && restore.entry == function.entry) {
                    text.getViewTreeObserver().addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener() {
                        @Override public boolean onPreDraw() {
                            text.getViewTreeObserver().removeOnPreDrawListener(this);
                            if (requestGeneration == viewGeneration && active == session) {
                                if (text.getParent() instanceof HorizontalScrollView) {
                                    ((View) text.getParent()).scrollTo(restore.scrollX, 0);
                                }
                                textScroll.scrollTo(0, restore.scrollY);
                            }
                            return true;
                        }
                    });
                }
            });
        });
    }

    /** The program changes, so the results of a search that still runs are of no use. */
    void abandonSearch() {
        if (searchCancel == null) return;
        searchCancel.set(true);
        searchCancel = null;
    }

    private void advanceViewGeneration() {
        ++viewGeneration;
        showPages(null, null, null);
        abandonSearch();
        pseudoDiagnostics.setVisibility(View.GONE);
        pseudoDiagnostics.setOnClickListener(null);
        if (pseudoDiagnosticsDialog != null) pseudoDiagnosticsDialog.dismiss();
    }

    private boolean isCurrentPseudoC(MintSession active, long generation, long entry) {
        return !isFinishing() && !isDestroyed() && active == session && active == model.session()
                && generation == viewGeneration && pane == Pane.C && selected != null && selected.entry == entry;
    }

    /** Says why the code is not complete. {@code current} is false once the result is not on the screen any more. */
    void showPseudoDiagnostics(MintSession.DecompileView result, java.util.function.BooleanSupplier current,
                               java.util.function.Consumer<MintSession.DecompileDiagnostic> open) {
        if (!current.getAsBoolean() || pseudoDiagnosticsDialog != null) return;

        ScrollView scroll = new ScrollView(this);
        LinearLayout reasons = new LinearLayout(this);
        reasons.setOrientation(LinearLayout.VERTICAL);
        int margin = Math.round(24 * getResources().getDisplayMetrics().density);
        reasons.setPaddingRelative(margin, 0, margin, margin / 2);
        scroll.addView(reasons);
        // The scope first: a partial in `decompile` and a budget stop in
        // `discovery` are different limits, and the cell says which contract bounds it.
        TextView scope = new TextView(this);
        scope.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall);
        scope.setPadding(0, margin / 2, 0, 0);
        scope.setText(getString(R.string.ws_decompile_scope, result.scope.analysis,
                result.scope.cell, result.scope.contract));
        // In the windows of Ghidra the reasons are translated and come first.
        final EngineText words = look == WorkspaceLook.GHIDRA ? EngineText.of(this) : null;
        if (words == null) reasons.addView(scope);
        for (MintSession.DecompileDiagnostic item : result.diagnostics) {
            TextView reason = new TextView(this);
            reason.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyMedium);
            reason.setPadding(0, margin / 2, 0, 0);
            String detail = words == null ? getString(R.string.ws_decompile_reason_stage, item.analysis, item.reason) : sentence(words.phrase(item.reason));
            reason.setText(item.address != null && item.instructionEnd == null
                    ? getString(R.string.ws_decompile_reason_address, detail, item.address) : detail);
            reasons.addView(reason);
            int action = switch (item.action) {
                case "inspect-listing" -> R.string.ws_decompile_action_listing;
                case "inspect-cfg" -> R.string.ws_decompile_action_cfg;
                case "review-prototype" -> R.string.ws_decompile_action_abi;
                case "review-type" -> R.string.ws_decompile_action_type;
                case "use-listing-or-ir" -> R.string.ws_decompile_action_budget;
                default -> 0;
            };
            if (action != 0) {
                TextView guidance = new TextView(this);
                guidance.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodySmall);
                guidance.setText(look.text(action));
                reasons.addView(guidance);
            }
            if (item.address != null && item.instructionEnd != null) {
                MaterialButton jump = new MaterialButton(this, null,
                        com.google.android.material.R.attr.materialButtonOutlinedStyle);
                jump.setText(getString(R.string.ws_decompile_go_to_instruction, item.address));
                jump.setOnClickListener(view -> {
                    if (current.getAsBoolean()) open.accept(item);
                });
                reasons.addView(jump);
            }
        }
        if (words != null) reasons.addView(scope);
        uiSettings().applyInterface(reasons);
        int heading = result.status == MintSession.DecompilationStatus.PARTIAL
                ? R.string.ws_decompile_why_partial : R.string.ws_decompile_details;
        final androidx.appcompat.app.AlertDialog dialog =
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(heading)
                        .setView(scroll).setPositiveButton(R.string.ws_close, null).create();
        pseudoDiagnosticsDialog = dialog;
        dialog.setOnDismissListener(ignored -> {
            if (pseudoDiagnosticsDialog == dialog) pseudoDiagnosticsDialog = null;
        });
        dialog.show();
    }

    private static String sentence(String text) { return text.isEmpty() ? text : text.substring(0, 1).toUpperCase(java.util.Locale.ROOT) + text.substring(1) + "."; }

    void dismissPseudoDiagnostics() {
        if (pseudoDiagnosticsDialog != null) pseudoDiagnosticsDialog.dismiss();
    }

    private String decompileStatusLine(MintSession.DecompilationStatus status,
                                       MintSession.CompletenessScope scope) {
        return getString(R.string.ws_decompile_status_line, getString(decompileStatusLabel(status)),
                scope.analysis, scope.cell);
    }

    static int decompileStatusLabel(MintSession.DecompilationStatus status) {
        return switch (status) {
            case COMPLETE -> R.string.patch_status_complete;
            case PARTIAL -> R.string.patch_status_partial;
            case UNSUPPORTED -> R.string.patch_status_unsupported;
            case BUDGET_EXHAUSTED -> R.string.patch_status_budget;
            case ERROR -> R.string.patch_status_error;
            case CANCELLED -> R.string.patch_status_cancelled;
        };
    }

    /**
     * What memory the selected function writes.
     *
     * <p>The engine builds the whole map, density bars included, and this pane just
     * shows it. Formatting it here would mean sending the slot table across JNI to
     * lay out text that has no other reader.
     */
    private void loadWriteMap(@NonNull FunctionRow function) {
        busy(true);
        text.setText("");
        final MintSession active = session;
        final long requestGeneration = viewGeneration;
        worker.execute(() -> {
            String body;
            try {
                if (active == null) throw new IllegalStateException("session is closed");
                body = active.writeMap(function.entry);
            } catch (RuntimeException e) {
                body = getString(R.string.ws_writes_failed, e.getMessage());
            }
            final CharSequence result = highlighter.code(
                    body == null || body.isEmpty() ? getString(R.string.ws_no_output) : body);
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || active != session || requestGeneration != viewGeneration) return;
                busy(false);
                text.setText(result);
            });
        });
    }

    private void select(@NonNull FunctionRow row) {
        sourceListing = null;
        selected = row;
        listingAddress = row.entry;
        pendingAddress = row.entry;
        model.rememberSelection(row.entry, listingAddress);
        history.push(row.entry);
        if (!openFunctions.contains(row)) openFunctions.add(row);
        updateSelectionChip();
        selectPane(Pane.DISASM);
    }

    private FunctionRow findFunction(long address) {
        FunctionRow containing = null;
        for (FunctionRow row : functions) {
            if (row.entry == address) return row;
            if (containing == null && Long.compareUnsigned(address - row.entry, Math.max(1, row.size)) < 0)
                containing = row;
        }
        return containing;
    }

    private void jumpTo(long address) {
        jumpTo(address,Pane.DISASM);
    }
    private void jumpTo(long address,int destinationPane) {
        sourceListing = null;
        reverseListing = null;
        FunctionRow row = findFunction(address);
        if (row == null) {
            selected = null;
            listingAddress = address;
            pendingAddress = -1;
            model.rememberSelection(-1,address);
            history.push(address);
            updateSelectionChip();
            selectPane(destinationPane);
            return;
        }
        selected = row;
        listingAddress = address;
        pendingAddress = row.entry;
        model.rememberSelection(row.entry, listingAddress);
        history.push(address);
        if (!openFunctions.contains(row)) openFunctions.add(row);
        updateSelectionChip();
        selectPane(destinationPane);
    }

    private boolean navigateBack() {
        if (pane == Pane.DISASM && sourceListing != null && selected != null
                && selected.entry == sourceListing.entry) {
            restoreSourceScroll = sourceListing;
            listingAddress = sourceListing.previousAddress;
            sourceListing = null;
            model.rememberSelection(selected.entry, listingAddress);
            selectPane(Pane.C);
            return true;
        }
        if (pane == reversePane && reverseListing != null) {
            final ListingOrigin origin = reverseListing;
            reverseListing = null;
            selected = origin.function;
            sourceListing = origin.source;
            restoreListingScroll = origin.scroll;
            listingAddress = origin.address;
            pendingAddress = selected == null ? -1 : selected.entry;
            if (selected != null && !openFunctions.contains(selected)) openFunctions.add(selected);
            model.rememberSelection(pendingAddress, listingAddress);
            updateSelectionChip();
            selectPane(Pane.DISASM);
            return true;
        }
        if (history.canGoBack()) {
            jumpTo(history.back());
            return true;
        }
        // Out of history but still inside a function: back should surface the whole
        // program before it leaves the app. Otherwise following a call chain to its
        // end and pressing back closes Mint, which is never what was meant.
        if (selected != null) {
            clearSelection();
            return true;
        }
        return false;
    }

    void busy(boolean value) {
        paneBusy = value;
        updateBusy();
    }

    void updateBusy() {
        boolean opening = model.isOpening();
        boolean editing = Boolean.TRUE.equals(model.editing().getValue());
        boolean value = paneBusy || opening || editing;
        returnToWelcome.setEnabled(!value);
        if (learnGuide != null) learnGuide.setEnabled(!value);
        findViewById(R.id.open).setEnabled(!opening && !editing);
        // Keep a static status and the same cancellation controls without running
        // the indeterminate progress animation throughout a long operation.
        boolean staticStatus = value && uiSettings().reduceMotion();
        screen.update(opening || editing, value);
        boolean searching = searchCancel != null;
        boolean canCancel = opening || editing || searching || (paneBusy && (scriptCancel != null || sandboxPreparing || sandboxPlugin != null));
        cancel.setEnabled((!searching || !searchCancel.get()) && (scriptCancel == null || !scriptCancel.get()));
        cancel.setVisibility(canCancel ? View.VISIBLE : View.GONE);
        openingStatus.setVisibility(canCancel || staticStatus ? View.VISIBLE : View.GONE);
        openingPhase.setVisibility(opening || editing || searching || staticStatus ? View.VISIBLE : View.INVISIBLE);
        main.removeCallbacks(progressPoll);
        if (opening) progressPoll.run();
        else {
            openingPhaseLabel = 0;
            if (editing) openingPhase.setText(R.string.ws_edit_analyzing);
            else if (searching) openingPhase.setText(R.string.ws_searching);
            else if (staticStatus) openingPhase.setText(R.string.ws_phase_waiting);
        }
        if (!value) retryVisualRefresh();
    }

    private void appendLog(@Nullable String message) {
        if (message == null || message.isEmpty()) return;
        logRing.append(message);
        log = logRing.text();
        if (pane == Pane.LOG) text.setText(log);
    }

    private void showProjectActions() {
        if (session == null) return;
        final com.google.android.material.bottomsheet.BottomSheetDialog sheet =
                new com.google.android.material.bottomsheet.BottomSheetDialog(this);
        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        LinearLayout content = new LinearLayout(this);content.setOrientation(LinearLayout.VERTICAL);
        int padding = Math.round(16 * getResources().getDisplayMetrics().density);
        content.setPadding(padding,padding,padding,padding);
        TextView title = new TextView(this);title.setText(R.string.ws_tools);
        title.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_HeadlineSmall);
        content.addView(title);
        final List<LinearLayout> sections = new ArrayList<>();
        final List<com.google.android.material.button.MaterialButton> headings = new ArrayList<>();
        for(int group=0;group<ProjectActions.GROUPS.length;++group) {
            final LinearLayout items = new LinearLayout(this);items.setOrientation(LinearLayout.VERTICAL);
            items.setVisibility(View.GONE);sections.add(items);
            com.google.android.material.button.MaterialButton heading = new com.google.android.material.button.MaterialButton(this, null,
                    com.google.android.material.R.attr.materialButtonOutlinedStyle);
            final String groupName=getString(ProjectActions.GROUPS[group]);
            heading.setText(groupName+"  ▾");heading.setAllCaps(false);
            heading.setContentDescription(groupName);ViewCompat.setStateDescription(heading,getString(R.string.help_collapsed));headings.add(heading);
            heading.setOnClickListener(view->{boolean expand=items.getVisibility()!=View.VISIBLE;
                for(int index=0;index<sections.size();++index){sections.get(index).setVisibility(View.GONE);
                    headings.get(index).setText(getString(ProjectActions.GROUPS[index])+"  ▾");ViewCompat.setStateDescription(headings.get(index),getString(R.string.help_collapsed));}
                items.setVisibility(expand?View.VISIBLE:View.GONE);
                if(expand){heading.setText(groupName+"  ▴");ViewCompat.setStateDescription(heading,getString(R.string.help_expanded));}});
            content.addView(heading,new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT));
            for(int action:ProjectActions.ITEMS[group]) {
                com.google.android.material.button.MaterialButton button = new com.google.android.material.button.MaterialButton(new android.view.ContextThemeWrapper(this,
                        com.google.android.material.R.style.Widget_Material3_Button_TextButton));
                button.setText(ProjectActions.LABELS[action]);button.setAllCaps(false);button.setSingleLine(false);button.setMaxLines(3);button.setGravity(android.view.Gravity.START | android.view.Gravity.CENTER_VERTICAL);
                if (action == 12) button.setEnabled(history.canGoForward());
                button.setOnClickListener(view->{sheet.dismiss();runProjectAction(action);});
                items.addView(button,new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT));
            }
            content.addView(items);
        }
        MaterialButton settings = new MaterialButton(this, null,
                com.google.android.material.R.attr.materialButtonOutlinedStyle);
        settings.setText(R.string.settings_title);
        settings.setAllCaps(false);
        settings.setOnClickListener(view -> {
            sheet.dismiss();
            openSettings();
        });
        content.addView(settings, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        MaterialButton support = new MaterialButton(this, null,
                com.google.android.material.R.attr.materialButtonOutlinedStyle);
        support.setText(R.string.support_mint);
        support.setAllCaps(false);
        support.setOnClickListener(view -> {
            sheet.dismiss();
            openPatreon();
        });
        content.addView(support, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        uiSettings().applyInterface(content);
        scroll.setFillViewport(false);
        scroll.addView(content);
        sheet.setContentView(scroll);
        // Keep the selected section reachable when the sheet grows after a tap.
        sheet.getBehavior().setState(com.google.android.material.bottomsheet.BottomSheetBehavior.STATE_EXPANDED);
        sheet.show();
    }

    private void runProjectAction(int which) {
        if(session==null)return;
        if (which == 0) promptSearch();
        else if (which == 1) {
            EditText input = new EditText(this); input.setHint(R.string.ws_go_to_hint);
            new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_go_to).setView(input)
                    .setPositiveButton(R.string.ws_go,(d,w) -> {
                        try { jumpTo(Long.parseUnsignedLong(input.getText().toString().trim().replaceFirst("^(0x|0X)",""),16)); }
                        catch (NumberFormatException e) { showProjectError(getString(R.string.ws_hex_error)); }
                    }).setNegativeButton(android.R.string.cancel,null).show();
        } else if (which == 2) editAddress(listingAddress);
        else if (which == 3) showReferences(listingAddress);
        else if(which==4 || which==5) {
            MintSession active = session;
            final boolean redo = which == 5;
            // Undo history is session-only. An empty stack here is a real "nothing
            // to reverse" — after a reopen or an import — not a failed replay, so
            // the message says so instead of showing a status code.
            undoEdit(active, redo);
        }
        else if(which==6)showMemoryBlocks();
        else if(which==7)showTypeManager();
        else if(which==8)showReport(getString(R.string.ws_provenance),active -> active.provenance(listingAddress));
        else if(which==9)showReport(getString(R.string.ws_cxx),MintSession::cxxMetadata);
        else if(which==10){MintSession active=session;mutateStructure(active, active::reanalyze);}
        else if(which==11){Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT);intent.setType("application/octet-stream");intent.addCategory(Intent.CATEGORY_OPENABLE);intent.putExtra(Intent.EXTRA_TITLE,"mint-patched.bin");startActivityForResult(intent,EXPORT_REQUEST);}
        else if(which==12 && history.canGoForward())jumpTo(history.forward());
        else if(which==13)showReport(getString(R.string.ws_dwarf_debug),MintSession::debugInfo);
        else if(which==14)promptAssembly(listingAddress);
        else if(which==15)promptScript(SCRIPT_EXAMPLE);
        else if(which==16){Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT);intent.setType("*/*");intent.addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(intent,SCRIPT_REQUEST);}
        else if(which==17)showVersionTracking();
        else if(which==18)showDebugger();
        else if(which==19)showNativePlugins();
        else if(which==20)showReport(getString(R.string.ws_call_prototypes),MintSession::interproceduralPrototypes);
        else if(which==21) {
            Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT);intent.setType("application/zip");
            intent.addCategory(Intent.CATEGORY_OPENABLE);intent.putExtra(Intent.EXTRA_TITLE,"mint-project.mintproj");
            startActivityForResult(intent,PROJECT_SAVE_REQUEST);
        } else if(which==22)pickDocument(PROJECT_OPEN_REQUEST);
        else if(which==23)showLocalVariables();
        else if(which==24){final long function=selected==null?listingAddress:selected.entry;showReport(getString(R.string.ws_abi_storage),s->s.abi(function));}
        else if(which==25)pickDocument(DEBUG_IMPORT_REQUEST);
        else if(which==26)preparePseudoCExport();
        else if(which==27)confirmDiscardDerivedCache();
        else if(which==28)showSuggestedLayouts();
        else if(which==29)chooseLook();
        else if(which==30)shareProject();
    }

    void undoEdit(MintSession active, boolean redo) {
        mutateProject(() -> {
            if ((redo ? active.redoDepth() : active.undoDepth()) == 0)
                throw new IllegalStateException(getString(redo ? R.string.ws_nothing_to_redo : R.string.ws_nothing_to_undo));
            model.runStructuralEdit(active, () -> active.undoEdit(redo));
        });
    }

    /** An edit that analyses the program again, so the user can stop it. */
    void mutateStructure(MintSession active, Runnable edit) {
        mutateProject(() -> model.runStructuralEdit(active, edit));
    }

    // The derived cache is the only state thrown away here, and a full analysis
    // rebuilds it immediately. The analysis log names the discard, so the user can
    // tell a recovery apart from an ordinary reanalysis.
    void confirmDiscardDerivedCache() {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(R.string.ws_discard_cache_title)
                .setMessage(R.string.ws_discard_cache_explanation)
                .setPositiveButton(R.string.ws_discard_cache, (d,w) -> {
                    final MintSession active=session;if(active==null)return;
                    mutateStructure(active, () -> { active.discardDerivedCache(); active.reanalyze(); });
                })
                .setNegativeButton(android.R.string.cancel,null).show();
    }

    void pickDocument(int request) {
        Intent intent=new Intent(Intent.ACTION_OPEN_DOCUMENT);intent.setType("*/*");intent.addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(intent,request);
    }
    private void importExternalDebug(Uri uri) {
        final MintSession active=session;if(active==null)return;
        android.widget.CheckBox unverified=new android.widget.CheckBox(this);unverified.setText(R.string.ws_debug_accept);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_debug_import_title)
                .setMessage(R.string.ws_debug_import_explanation)
                .setView(unverified).setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ws_import,(dialog,button)->{
                    final boolean allow=unverified.isChecked();mutateProject(()->{java.io.File temporary=null;
                        try{temporary=java.io.File.createTempFile("mint-debug-",".bin",getCacheDir());
                            try(java.io.InputStream input=getContentResolver().openInputStream(uri);java.io.FileOutputStream output=new java.io.FileOutputStream(temporary)) {
                                if(input==null)throw new java.io.IOException(getString(R.string.ws_debug_open_failed));byte[] buffer=new byte[65536];long size=0;int count;
                                while((count=input.read(buffer))!=-1){size+=count;if(size>ProjectArchive.MAX_DEBUG)throw new java.io.IOException(getString(R.string.ws_debug_size));output.write(buffer,0,count);}output.getFD().sync();
                            }
                            active.importDebug(temporary.getAbsolutePath(),allow);
                        }catch(java.io.IOException error){throw new IllegalStateException(error.getMessage(),error);}
                        finally{if(temporary!=null)temporary.delete();}
                    });
                }).show();
    }
    void showVersionTracking() {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_tracking_title)
                .setItems(new String[]{getString(R.string.ws_tracking_open), getString(R.string.ws_tracking_function_diff), getString(R.string.ws_tracking_confirm_pair), getString(R.string.ws_tracking_confirmed_pairs), getString(R.string.ws_tracking_transfer_preview), getString(R.string.ws_tracking_transfer_apply), getString(R.string.ws_tracking_save_pairs), getString(R.string.ws_tracking_load_pairs)},(d,which) -> {
                    if(which==0) {
                        if(model.rawConfig()!=null)new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_tracking_format)
                                .setMessage(model.rawConfig().machOSlice?getString(R.string.ws_tracking_macho):getString(R.string.ws_tracking_raw))
                                .setPositiveButton(R.string.ws_choose_binary,(a,b)->pickDocument(COMPARISON_REQUEST)).setNegativeButton(android.R.string.cancel,null).show();
                        else pickDocument(COMPARISON_REQUEST);
                    } else if(which==1)showReport(getString(R.string.ws_tracking_semantic_diff),active->active.comparison("diff",0,0,""));
                    else if(which==2)promptFunctionPair();
                    else if(which==3)showReport(getString(R.string.ws_tracking_confirmed_pairs),active->active.comparison("tracking",0,0,""));
                    else if(which==4)previewTransfer(false);
                    else if(which==5)previewTransfer(true);
                    else if(which==6){Intent intent=new Intent(Intent.ACTION_CREATE_DOCUMENT);intent.setType("application/octet-stream");intent.addCategory(Intent.CATEGORY_OPENABLE);intent.putExtra(Intent.EXTRA_TITLE,"mint-version-tracking.minttracking");startActivityForResult(intent,TRACKING_SAVE_REQUEST);}
                    else if(which==7)pickDocument(TRACKING_LOAD_REQUEST);
                }).show();
    }
    private void trackingDocument(Uri document,boolean save) {
        final MintSession active=session;if(active==null)return;busy(true);
        submitProjectTask(()->{
            java.io.File temporary=new java.io.File(getCacheDir(),"mint-tracking-"+java.util.UUID.randomUUID()+".bin");String result;
            try {
                if(save) {
                    // Same transfer policy as the patched export (state-transactions.md section 6, "Document exports").
                    ProjectTransfer.export(this,document,staged->active.comparison("save",0,0,staged.getAbsolutePath()));
                    result=getString(R.string.ws_tracking_saved);
                } else {
                    try(java.io.InputStream input=getContentResolver().openInputStream(document);java.io.FileOutputStream output=new java.io.FileOutputStream(temporary)) {
                        if(input==null)throw new java.io.IOException(getString(R.string.ws_tracking_open_source));
                        byte[] buffer=new byte[8192];int count;long size=0;while((count=input.read(buffer))!=-1){if((size+=count)>16*1024*1024)throw new java.io.IOException(getString(R.string.ws_tracking_size));output.write(buffer,0,count);}output.getFD().sync();
                    }
                    result=active.comparison("load",0,0,temporary.getAbsolutePath());
                }
            }catch(Exception e){result=save ? ProjectTransfer.exportMessage(this, R.string.ws_tracking_save_failed, e)
                    : getString(R.string.ws_tracking_load_failed, e.getMessage());}
            finally{if(temporary.exists())temporary.delete();}
            final String body=result;main.post(()->{if(isDestroyed() || active!=session)return;busy(false);displayReport(getString(R.string.ws_tracking_short),body);});
        });
    }
    private void openComparison(Uri uri) {
        final MintSession active=session;if(active==null)return;final RawImportConfig raw=model.rawConfig();busy(true);
        submitProjectTask(()->{
            String result;try {
                java.io.File input=ProjectStore.importBinary(this,uri,new java.util.concurrent.atomic.AtomicBoolean(false),raw);
                ProjectStore.nameWhenNew(this,input,WorkspaceViewModel.displayName(this,uri),raw);
                String project=new java.io.File(input.getParentFile(),"program.mint").getAbsolutePath();
                result=raw!=null && raw.machOSlice?active.openComparisonMachO(input.getAbsolutePath(),project):active.openComparison(input.getAbsolutePath(),project,raw!=null);
            }catch(Exception e){result=e.getMessage();}
            final String body=result;main.post(()->{if(isDestroyed() || active!=session)return;busy(false);displayReport(getString(R.string.ws_tracking_comparison_program),body);});
        });
    }
    private void promptFunctionPair() {
        LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);
        EditText source=new EditText(this);source.setHint(R.string.ws_tracking_source_address);source.setText("0x"+Long.toUnsignedString(screen.address(),16));fields.addView(source);
        EditText target=new EditText(this);target.setHint(R.string.ws_tracking_target_address);fields.addView(target);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_tracking_confirm_title)
                .setMessage(R.string.ws_tracking_confirm_details)
                .setView(fields).setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ws_tracking_confirm_button,(d,w)->{
                    try {long from=parseHexAddress(source.getText().toString()),to=parseHexAddress(target.getText().toString());showReport(getString(R.string.ws_tracking_confirmed_pair),active->active.comparison("confirm",from,to,""));}
                    catch(NumberFormatException e){showProjectError(getString(R.string.ws_tracking_bad_addresses));}
                }).show();
    }
    static long parseHexAddress(String value) {return Long.parseUnsignedLong(value.trim().replaceFirst("^(0x|0X)",""),16);}
    private void previewTransfer(boolean apply) {
        final MintSession active=session;if(active==null)return;busy(true);
        worker.execute(()->{
            String result=null,error=null;try{result=active.comparison("preview",0,0,"");}catch(RuntimeException e){error=e.getMessage();}
            final String body=result,failure=error;main.post(()->{
                if(isDestroyed() || active!=session)return;busy(false);if(failure!=null){showProjectError(failure);return;}
                if(!apply){displayReport(getString(R.string.ws_tracking_transfer_preview_title),body);return;}
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_tracking_transfer_confirm)
                        .setMessage(body+"\n"+getString(R.string.ws_tracking_transfer_details))
                        .setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ws_tracking_transfer_button,(d,w)->showReport(getString(R.string.ws_tracking_transfer_result),s->s.comparison("apply",0,0,""))).show();
            });
        });
    }
    void showDebugger() {
        MintSession active = session;
        if (active == null) return;
        worker.execute(() -> {
            try {
                var state = new DebuggerActions(active.debugger("ui-capabilities", 0, 0));
                main.post(() -> {
                    if (!isFinishing() && !isDestroyed() && active == session) showDebuggerMenu(state);
                });
            } catch (RuntimeException error) {
                main.post(() -> {
                    if (!isFinishing() && !isDestroyed() && active == session) showProjectError(error.getMessage());
                });
            }
        });
    }

    private void showDebuggerMenu(DebuggerActions state) {
        String[] actions={getString(R.string.advanced_debug_connect_title), getString(R.string.advanced_debug_status), getString(R.string.advanced_debug_attach_action), getString(R.string.advanced_debug_registers), getString(R.string.advanced_debug_read_memory), getString(R.string.advanced_debug_set_break), getString(R.string.advanced_debug_remove_break), getString(R.string.advanced_debug_step), getString(R.string.advanced_debug_continue), getString(R.string.advanced_debug_interrupt), getString(R.string.advanced_debug_wait), getString(R.string.advanced_debug_disconnect), getString(R.string.advanced_debug_threads_select), getString(R.string.advanced_debug_frames), getString(R.string.advanced_debug_modules), getString(R.string.advanced_debug_map), getString(R.string.advanced_debug_jump), getString(R.string.advanced_debug_rsp_layout), getString(R.string.advanced_debug_unmap)};
        var adapter = new android.widget.ArrayAdapter<String>(this, android.R.layout.simple_list_item_2,
                android.R.id.text1, actions) {
            @Override public boolean areAllItemsEnabled() { return false; }
            @Override public boolean isEnabled(int position) { return state.disabledReason(position) == 0; }
            @Override public View getView(int position, View recycled, ViewGroup parent) {
                View row = super.getView(position, recycled, parent);
                int reason = state.disabledReason(position);
                TextView title = row.findViewById(android.R.id.text1);
                title.setEnabled(reason == 0);
                title.setSingleLine(false);
                TextView note = row.findViewById(android.R.id.text2);
                note.setVisibility(reason == 0 ? View.GONE : View.VISIBLE);
                note.setSingleLine(false);
                if (reason != 0) note.setText(reason);
                row.setEnabled(reason == 0);
                return row;
            }
        };
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_debugger)
                .setAdapter(adapter,(d,which)->{
                    if (!adapter.isEnabled(which)) return;
                    if(which==0){promptDebuggerConnection();return;}
                    if(which==12){showDebuggerThreads();return;}
                    if(which==13){showDebuggerFrames();return;}
                    if(which==15){promptDebuggerMapping();return;}
                    if(which==16){runDebuggerAndFollowPc("pc-image");return;}
                    if(which==2){EditText pid=new EditText(this);pid.setHint(getString(R.string.advanced_debug_pid_hint));pid.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
                        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(getString(R.string.advanced_debug_attach_title))
                                .setMessage(getString(R.string.advanced_debug_attach_help))
                                .setView(pid).setNegativeButton(android.R.string.cancel,null).setPositiveButton(getString(R.string.advanced_debug_attach),(a,b)->{
                                    try{long id=Long.parseLong(pid.getText().toString().trim());if(id<=0)throw new NumberFormatException();showReport(getString(R.string.advanced_debug_attach_report),s->s.debugger("attach",0,id));}
                                    catch(NumberFormatException e){showProjectError(getString(R.string.advanced_debug_bad_pid));}
                                }).show();return;
                    }
                    String[] ops={"","status","","registers","memory-image","break-image","unbreak-image","step","continue","interrupt","wait","disconnect","threads","stack","modules","map-image","pc-image","layout","unmap"};
                    final long at=screen.address();
                    if(which>=5 && which<=9)new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(actions[which])
                            .setMessage(getString(R.string.advanced_debug_confirm))
                            .setNegativeButton(android.R.string.cancel,null).setPositiveButton(getString(R.string.advanced_debug_execute),(a,b)->{if(which==7 || which==9)runDebuggerAndFollowPc(ops[which]);else showReport(getString(R.string.advanced_debug_report),s->s.debugger(ops[which],at,0));}).show();
                    else if(which==10)runDebuggerAndFollowPc("wait");
                    else showReport(getString(R.string.advanced_debug_report),s->s.debugger(ops[which],at,which==4?256:0));
                }).show();
    }
    private void promptDebuggerMapping() {
        EditText runtime=new EditText(this);runtime.setHint(getString(R.string.advanced_debug_runtime_base));
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(getString(R.string.advanced_debug_aslr_title))
                .setMessage(getString(R.string.advanced_debug_aslr_help))
                .setView(runtime).setNegativeButton(android.R.string.cancel,null).setPositiveButton(getString(R.string.advanced_debug_map_apply),(d,w)->{
                    try{String text=runtime.getText().toString().trim();if(text.startsWith("0x"))text=text.substring(2);long base=Long.parseUnsignedLong(text,16);showReport(getString(R.string.advanced_debug_map_report),s->s.debugger("map-image",base,0));}
                    catch(NumberFormatException e){showProjectError(getString(R.string.advanced_debug_bad_base));}
                }).show();
    }
    private void showDebuggerThreads() {
        final MintSession active=session;if(active==null)return;busy(true);
        worker.execute(()->{String result;try{result=active.debugger("threads",0,0);}catch(Exception e){result=e.getMessage();}final String body=result;
            main.post(()->{if(isDestroyed() || active!=session)return;busy(false);
                java.util.ArrayList<String> rows=new java.util.ArrayList<>();java.util.ArrayList<Long> ids=new java.util.ArrayList<>(),processes=new java.util.ArrayList<>();
                for(String line:body.split("\\n")){int tab=line.indexOf('\t');if(tab<1)continue;try{
                    DebuggerThreadId identity=DebuggerThreadId.parse(line.substring(0,tab));
                    ids.add(identity.thread);processes.add(identity.process);rows.add(line);
                }catch(NumberFormatException ignored){}}
                if(rows.isEmpty()){displayReport(getString(R.string.advanced_debug_threads),body);return;}
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(getString(R.string.advanced_debug_select_thread)).setItems(rows.toArray(new String[0]),(d,index)->showReport(getString(R.string.advanced_debug_selected_thread),s->s.debugger("thread",processes.get(index),ids.get(index)))).setNegativeButton(getString(R.string.advanced_close),null).show();
            });});
    }
    private void showDebuggerFrames() {
        final MintSession active=session;if(active==null)return;busy(true);
        worker.execute(()->{String result;try{result=active.debugger("stack",0,64);}catch(Exception error){result=error.getMessage();}final String body=result;
            main.post(()->{if(isDestroyed() || active!=session)return;busy(false);java.util.ArrayList<String> labels=new java.util.ArrayList<>();java.util.ArrayList<Long> addresses=new java.util.ArrayList<>();
                for(String line:body.split("\n")){String[] fields=line.split("\t",-1);if(fields.length<4 || !fields[2].startsWith("image 0x"))continue;
                    try{addresses.add(Long.parseUnsignedLong(fields[2].substring(8),16));labels.add(fields[3]+" — "+fields[2]+(fields.length>4?" — "+fields[4]:""));}catch(NumberFormatException ignored){}}
                if(labels.isEmpty()){displayReport(getString(R.string.advanced_debug_unmapped_frames),body);return;}
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(getString(R.string.advanced_debug_mapped_frames)).setItems(labels.toArray(new String[0]),(d,index)->screen.goTo(addresses.get(index))).setNeutralButton(getString(R.string.advanced_debug_full_report),(d,w)->displayReport(getString(R.string.advanced_debug_frames),body)).setNegativeButton(getString(R.string.advanced_close),null).show();
            });});
    }
    private void runDebuggerAndFollowPc(String operation) {
        final MintSession active=session;if(active==null)return;busy(true);
        worker.execute(()->{String result,pc=null;try{result=active.debugger(operation,0,0);try{pc=operation.equals("pc-image")?result:active.debugger("pc-image",0,0);}catch(Exception e){result+="\n" + getString(R.string.advanced_debug_pc_not_synced, e.getMessage());}}catch(Exception e){result=e.getMessage();}
            final String body=result,position=pc;main.post(()->{if(isDestroyed() || active!=session)return;busy(false);
                if(position!=null){int tab=position.indexOf('\t');if(tab>2 && position.startsWith("0x"))try{screen.goTo(Long.parseUnsignedLong(position.substring(2,tab),16));}catch(NumberFormatException ignored){}}
                displayReport(getString(R.string.advanced_debug_report),body);
            });});
    }
    private void promptDebuggerConnection() {
        LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);
        android.widget.Spinner backend=new android.widget.Spinner(this);backend.setAdapter(new android.widget.ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{getString(R.string.advanced_debug_rsp_backend), getString(R.string.advanced_debug_dap_backend)}));fields.addView(backend);
        EditText host=new EditText(this);host.setHint(getString(R.string.advanced_debug_host_hint));host.setText("127.0.0.1");fields.addView(host);
        EditText port=new EditText(this);port.setHint(getString(R.string.advanced_debug_port_hint));port.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);fields.addView(port);
        android.widget.CheckBox remote=new android.widget.CheckBox(this);remote.setText(getString(R.string.advanced_debug_remote_enable));fields.addView(remote);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(getString(R.string.advanced_debug_connect_external))
                .setMessage(getString(R.string.advanced_debug_connect_help))
                .setView(fields).setNegativeButton(android.R.string.cancel,null).setPositiveButton(getString(R.string.advanced_debug_connect),(d,w)->{
                    try{int number=Integer.parseInt(port.getText().toString().trim());String address=host.getText().toString().trim();boolean dap=backend.getSelectedItemPosition()==1,allow=remote.isChecked();showReport(getString(R.string.advanced_debug_connection_report),s->s.connectDebugger(address,number,dap,allow));}
                    catch(NumberFormatException e){showProjectError(getString(R.string.advanced_debug_bad_port));}
                }).show();
    }
    void showNativePlugins() {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_plugins)
                .setItems(new String[]{getString(R.string.ws_plugin_load_trusted), getString(R.string.ws_plugin_list_commands), getString(R.string.ws_plugin_run_command), getString(R.string.ws_plugin_run_isolated), getString(R.string.ws_plugin_unload)},(d,which)->{
                    if(which==0)pickDocument(PLUGIN_REQUEST);
                    else if(which==1)showReport(getString(R.string.ws_plugin_commands),MintSession::pluginCommands);
                    else if(which==3)pickDocument(SANDBOX_PLUGIN_REQUEST);
                    else if(which==4) {
                        // Trust is revocable: a loaded plugin can be taken back without
                        // reopening the project, and the list names the ID to use.
                        LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);
                        EditText id=new EditText(this);id.setHint(R.string.ws_plugin_unload_hint);fields.addView(id);
                        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_plugin_unload_title)
                                .setView(fields).setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ws_run,(a,b)->{
                                    String plugin=id.getText().toString().trim();
                                    if(plugin.isEmpty()){showProjectError(getString(R.string.ws_plugin_bad_args));return;}
                                    showReport(getString(R.string.ws_plugin_unload_report),s->s.unloadPlugin(plugin));
                                    screen.suspend(true);screen.reload();
                                }).show();
                    }
                    else {
                        LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);
                        EditText command=new EditText(this);command.setHint("plugin-id/command-id");fields.addView(command);
                        EditText arguments=new EditText(this);arguments.setHint(R.string.ws_plugin_arguments);fields.addView(arguments);
                        android.widget.CheckBox edits=new android.widget.CheckBox(this);edits.setText(R.string.ws_plugin_allow_edits);fields.addView(edits);
                        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_plugin_run_trusted)
                                .setMessage(R.string.ws_plugin_trusted_explanation)
                                .setView(fields).setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ws_run,(a,b)->{
                                    String id=command.getText().toString(),args=arguments.getText().toString();boolean allow=edits.isChecked();
                                    if(allow)screen.suspend(true);
                                    showReport(getString(R.string.ws_plugin_output),s->s.runPlugin(id,args,allow));
                                    if(allow)screen.reload();
                                }).show();
                    }
                }).show();
    }
    private void openIsolatedPlugin(Uri uri) {
        final MintSession active=session;final java.io.File binary=model.binaryFile();final RawImportConfig config=model.rawConfig();
        if(active==null || binary==null)return;
        if(android.os.Build.VERSION.SDK_INT<29){showProjectError(getString(R.string.ws_plugin_requires_android));return;}
        if(sandboxPlugin!=null || sandboxPreparing){showProjectError(getString(R.string.ws_plugin_running));return;}
        LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);
        EditText command=new EditText(this);command.setHint("plugin-id/command-id");fields.addView(command);
        EditText arguments=new EditText(this);arguments.setHint(R.string.ws_plugin_arguments);fields.addView(arguments);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_plugin_isolated_title)
                .setMessage(R.string.ws_plugin_isolated_explanation)
                .setView(fields).setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ws_run,(d,w)->{
                    if(sandboxPlugin!=null || sandboxPreparing)return;
                    final String id=command.getText().toString(),args=arguments.getText().toString();
                    if(id.isEmpty() || id.length()>160 || args.length()>4096){showProjectError(getString(R.string.ws_plugin_bad_args));return;}
                    sandboxPreparing=true;sandboxCopyCancelled=new java.util.concurrent.atomic.AtomicBoolean();
                    final java.util.concurrent.atomic.AtomicBoolean cancelled=sandboxCopyCancelled;busy(true);
                    worker.execute(()->{
                        java.io.File file=null;String failure=null;
                        try {
                            java.io.File root=new java.io.File(getCodeCacheDir(),"mint-isolated-plugins");
                            if(!root.isDirectory() && !root.mkdirs())throw new java.io.IOException(getString(R.string.ws_plugin_copy_directory));
                            file=java.io.File.createTempFile("plugin-",".so",root);
                            try(java.io.InputStream input=getContentResolver().openInputStream(uri);java.io.FileOutputStream output=new java.io.FileOutputStream(file)) {
                                if(input==null || !file.setReadOnly())throw new java.io.IOException(getString(R.string.ws_plugin_copy_protection));
                                byte[] buffer=new byte[65536];int n;long size=0;
                                while((n=input.read(buffer))!=-1){if(cancelled.get())throw new java.io.IOException(getString(R.string.ws_plugin_cancelled));if((size+=n)>16*1024*1024)throw new java.io.IOException(getString(R.string.ws_plugin_size));output.write(buffer,0,n);}
                                if(size==0)throw new java.io.IOException(getString(R.string.ws_plugin_empty));output.getFD().sync();
                            }
                        }catch(Exception error){failure=error.getMessage();}
                        final java.io.File copied=file;final String problem=failure;
                        main.post(()->{
                            sandboxPreparing=false;
                            if(isDestroyed() || active!=session || cancelled.get() || problem!=null){
                                if(copied!=null)copied.delete();
                                if(!isDestroyed() && active==session){busy(false);displayReport(getString(R.string.ws_plugin_isolated_report),cancelled.get()?getString(R.string.ws_plugin_cancelled):problem);}
                                return;
                            }
                            try {
                                sandboxPlugin=new com.ccs.mint.plugin.SandboxPluginClient(this,binary,copied,id,args,
                                        config==null?"":config.architecture,config==null?0:config.baseAddress,config==null?0:config.entryAddress,config!=null&&config.machOSlice,60000,
                                        (success,output,uid,pid)->{sandboxPlugin=null;if(!isDestroyed() && active==session){busy(false);displayReport(getString(R.string.ws_plugin_isolated_report),output);}});
                                sandboxPlugin.start();
                            }catch(Exception error){sandboxPlugin=null;copied.delete();busy(false);showProjectError(error.getMessage());}
                        });
                    });
                }).show();
    }

    private void openNativePlugin(Uri uri) {
        final MintSession active=session;if(active==null)return;
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_plugin_trust_title)
                .setMessage(R.string.ws_plugin_trust_details)
                .setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ws_plugin_trust_button,(d,w)->{
                    busy(true);worker.execute(()->{
                        java.io.File file=null;String result;
                        try {
                            java.io.File root=new java.io.File(getCodeCacheDir(),"mint-plugins");if(!root.isDirectory() && !root.mkdirs())throw new java.io.IOException(getString(R.string.ws_plugin_directory));
                            file=java.io.File.createTempFile("plugin-",".so",root);
                            // Set read-only before loading executable code on modern Android.
                            try(java.io.InputStream input=getContentResolver().openInputStream(uri);java.io.FileOutputStream output=new java.io.FileOutputStream(file)) {
                                if(input==null)throw new java.io.IOException(getString(R.string.ws_plugin_open_failed));if(!file.setReadOnly())throw new java.io.IOException(getString(R.string.ws_plugin_protect_failed));
                                byte[] buffer=new byte[65536];int n;long size=0;
                                while((n=input.read(buffer))!=-1){if((size+=n)>16*1024*1024)throw new java.io.IOException(getString(R.string.ws_plugin_size));output.write(buffer,0,n);}output.getFD().sync();
                            }
                            result=active.loadPlugin(file.getAbsolutePath(),true);
                        }catch(Exception e){if(file!=null && file.exists())file.delete();result=e.getMessage();}
                        final String body=result;main.post(()->{if(isDestroyed() || active!=session)return;busy(false);displayReport(getString(R.string.ws_plugin_load_report),body);});
                    });
                }).show();
    }

    void showProjectError(String message) {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_project_title).setMessage(message)
                .setPositiveButton(android.R.string.ok,null).show();
    }

    void showLocalVariables() {
        final MintSession active=session;if(active==null)return;
        final long function=screen.functionOrAddress();busy(true);
        worker.execute(() -> {
            String result;try{result=active.locals(function);}catch(RuntimeException error){result=error.getMessage();}
            final String report=result;
            main.post(() -> {
                if(isDestroyed() || active!=session)return;busy(false);
                List<String[]> rows=new ArrayList<>();List<String> labels=new ArrayList<>();
                if(report!=null)for(String line:report.split("\n")) {
                    String[] fields=line.split("\t",-1);
                    if(fields.length!=5 || fields[0].equals("identity"))continue;
                    rows.add(fields);labels.add(getString(R.string.ws_local_row, fields[1], fields[3], fields[4], fields[2].isEmpty() ? "" : " : " + fields[2]));
                }
                if(rows.isEmpty()){displayReport(getString(R.string.ws_locals_report),report);return;}
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_locals_title)
                        .setItems(labels.toArray(new String[0]),(dialog,which) -> {
                            String[] row=rows.get(which);LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);
                            EditText name=new EditText(this),type=new EditText(this);
                            name.setHint(R.string.ws_local_name);name.setText(row[1]);
                            type.setHint(R.string.ws_local_type);type.setText(row[2]);fields.addView(name);fields.addView(type);
                            new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(getString(R.string.ws_local_edit, row[1]))
                                    .setMessage(getString(R.string.edit_local_scope, function) + "\n" + getString(R.string.ws_locals_help))
                                    .setView(fields).setNegativeButton(android.R.string.cancel,null)
                                    .setNeutralButton(R.string.ws_local_remove,(d,w)->mutateProject(()->active.editLocal(function,row[0],"","")))
                                    .setPositiveButton(R.string.ws_save,(d,w)->{String edited=name.getText().toString().trim(),declared=type.getText().toString().trim();mutateProject(()->active.editLocal(function,row[0],edited,declared));}).show();
                        }).setNegativeButton(R.string.ws_close,null).show();
            });
        });
    }

    void showSuggestedLayouts() {
        final MintSession active=session;if(active==null)return;
        final long function=screen.functionOrAddress();busy(true);
        worker.execute(() -> {
            String result;try{result=active.layouts(function);}catch(RuntimeException error){result="! "+error.getMessage();}
            final String report=result==null?"":result;
            main.post(() -> {
                if(isDestroyed() || active!=session)return;busy(false);
                List<String[]> rows=new ArrayList<>();List<String> labels=new ArrayList<>();
                for(String line:report.split("\n")) {
                    String[] fields=line.split("\t",-1);if(fields.length!=5)continue;
                    boolean withheld=fields[3].equals("withheld");
                    rows.add(fields);labels.add(getString(R.string.ws_layout_row,fields[1],withheld?getString(R.string.ws_layout_withheld):fields[3]));
                }
                if(rows.isEmpty()){displayReport(getString(R.string.ws_layouts),report.isEmpty()?getString(R.string.ws_layouts_none):report);return;}
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_layouts)
                        .setItems(labels.toArray(new String[0]),(dialog,which) -> {
                            String[] row=rows.get(which);
                            com.google.android.material.dialog.MaterialAlertDialogBuilder details=new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                                    .setTitle(getString(R.string.ws_layout_title,row[1])).setNegativeButton(android.R.string.cancel,null);
                            if(row[3].equals("withheld")){details.setMessage(getString(R.string.ws_layout_withheld)+"\n\n"+row[4]).show();return;}
                            EditText name=new EditText(this);name.setHint(R.string.ws_layout_name);name.setText(row[2]);
                            details.setMessage(row[3].replace("{","\n  ").replace(";","\n  ").replace("}","")+(row[4].isEmpty()?"":"\n\n"+row[4])+"\n\n"+getString(look.text(R.string.ws_layout_help)))
                                    .setView(name).setPositiveButton(R.string.ws_layout_accept,(d,w)->{
                                        String chosen=name.getText().toString().trim();mutateProject(()->active.acceptLayout(function,row[0],chosen));}).show();
                        }).setNegativeButton(R.string.ws_close,null).show();
            });
        });
    }

    void promptAssembly(long address) {
        final MintSession active=session;if(active==null)return;
        EditText input = new EditText(this);
        uiSettings().applyCode(input);
        input.setMinLines(4);
        input.setHint("nop\nret");
        patchDialogCode.attachAssemblyHighlighting(input);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(getString(R.string.patch_assemble_at, address))
                .setMessage(R.string.patch_assemble_help)
                .setView(input).setNegativeButton(android.R.string.cancel,null)
                .setPositiveButton(R.string.patch_preview,(d,w) -> {
                    final String source=input.getText().toString();busy(true);
                    worker.execute(() -> {
                        final String bytes, original;
                        final String mode;
                        final long at, revision;
                        final int firstWidth;
                        try {
                            mode = active.architectureAt(address);
                            at = active.canonicalAddress(address);
                            revision = active.programRevision();
                            bytes=active.assemble(address,source,false);
                            original=active.patchReviewBytes(at, PatchComparison.byteCount(bytes));
                            firstWidth = active.instructionWidth(at);
                        } catch(RuntimeException e) {
                            main.post(() -> {
                                if (isDestroyed() || active != session) return;
                                busy(false);
                                showProjectError(e.getMessage());
                            });
                            return;
                        }
                        final String encoded=bytes;
                        final String before = original;
                        main.post(() -> {
                            if(isDestroyed() || active!=session)return;busy(false);
                            new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                                    .setTitle(R.string.patch_confirm_title)
                                    .setView(patchDialogCode.scrollView(
                                            patchDialogCode.preview(at, source, before, encoded, mode, firstWidth), uiSettings()))
                                    .setNegativeButton(android.R.string.cancel,null)
                                    .setPositiveButton(R.string.patch_apply,(confirm,button) ->
                                            applyPatchWithComparison(active, address, encoded, true, () -> {
                                                if (revision != active.programRevision() || !mode.equals(active.architectureAt(address))
                                                        || !encoded.equals(active.assemble(address, source, false)))
                                                    throw new IllegalStateException(getString(R.string.patch_encoding_changed));
                                                active.assemble(address, source, true);
                                            })).show();
                        });
                    });
                }).show();
    }

    void promptScript(String source) {
        final MintSession active=session;if(active==null)return;
        LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);
        EditText input = new EditText(this);
        uiSettings().applyCode(input);
        input.setText(source);
        input.setMinLines(5);
        input.setMaxLines(14);
        fields.addView(input);
        android.widget.CheckBox edits=new android.widget.CheckBox(this);edits.setText(getString(R.string.advanced_script_allow_edits));fields.addView(edits);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(getString(R.string.advanced_script_title))
                .setMessage(getString(R.string.advanced_script_help))
                .setView(fields).setNegativeButton(android.R.string.cancel,null).setPositiveButton(getString(R.string.advanced_run),(dialog,which) -> {
                    final String text=input.getText().toString();final boolean allow=edits.isChecked();
                    if (scriptCancel != null) return;
                    var token = new java.util.concurrent.atomic.AtomicBoolean();
                    scriptCancel = token;
                    screen.suspend(allow);busy(true);
                    worker.execute(() -> {
                        String result;
                        try {
                            result = token.get() ? getString(R.string.advanced_script_cancelled)
                                    : active.runScript(text, allow, token);
                        } catch (RuntimeException error) {
                            result = error.getMessage();
                        }
                        final String output=result;
                        main.post(() -> {
                            scriptCancel = null;
                            if(isDestroyed() || active!=session)return;busy(false);
                            displayReport(getString(R.string.advanced_script_output),output);
                            if(allow)screen.reload();
                        });
                    });
                }).show();
    }

    private void openScript(Uri uri) {
        final MintSession active=session;if(active==null)return;busy(true);
        worker.execute(() -> {
            String source=null,error=null;
            try(java.io.InputStream input=getContentResolver().openInputStream(uri);java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream()) {
                if(input==null)throw new java.io.IOException(getString(R.string.advanced_script_open_error));
                byte[] buffer=new byte[4096];int count;
                while((count=input.read(buffer))!=-1){if(bytes.size()+count>256*1024)throw new java.io.IOException(getString(R.string.advanced_script_size_error));bytes.write(buffer,0,count);}
                source=new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8);
            }catch(Exception e){error=e.getMessage();}
            final String text=source,failure=error;
            main.post(() -> {if(isDestroyed() || active!=session)return;busy(false);if(failure!=null)showProjectError(failure);else promptScript(text);});
        });
    }

    private String addressImpact(String kind, long address, @Nullable long[] owner) {
        int effect = switch (kind) {
            case "name" -> R.string.edit_name_scope;
            case "comment" -> R.string.edit_comment_scope;
            case "bookmark" -> R.string.edit_bookmark_scope;
            case "data" -> R.string.edit_data_scope;
            case "prototype" -> R.string.edit_prototype_scope;
            case "function" -> R.string.edit_function_scope;
            default -> R.string.edit_patch_scope;
        };
        String location = owner == null ? String.format(Locale.US, "0x%x", address)
                : getString(R.string.edit_owner, address, owner[0], owner[1], owner[2]);
        return location + "\n" + getString(effect);
    }

    private void editAddress(long address) {
        final MintSession active = session;
        if (active == null) return;
        String[] kinds = {"name","comment","bookmark","data","prototype","function","patch"};
        int[] actions = {R.string.address_rename_symbol, R.string.address_comment,
                R.string.address_bookmark, R.string.address_define_data,
                R.string.address_prototype, R.string.address_define_function,
                R.string.address_patch_hex, R.string.address_references,
                R.string.address_show_pseudo_c, R.string.address_show_ir,
                R.string.address_show_cfg, R.string.assemble_patch_here,
                R.string.address_show_source};
        String[] labels = new String[actions.length];
        for (int index = 0; index < actions.length; index++) labels[index] = getString(actions[index]);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(String.format(Locale.US,"0x%x",address))
                .setItems(labels,(dialog,which) -> {
                    if (which == 7) { showReferences(address); return; }
                    if (which == 8) { showAddressIn(active, address, Pane.C); return; }
                    if (which == 9) { showAddressIn(active, address, Pane.IR); return; }
                    if (which == 10) { showAddressIn(active, address, Pane.GRAPH); return; }
                    if (which == 11) { promptAssembly(address); return; }
                    if (which == 12) { showSource(address); return; }
                    String kind = kinds[which];
                    readAnnotation(active, address, kind, saved -> {
                        EditText input = new EditText(this); input.setText(saved.text);
                        input.setHint(R.string.address_empty_override);
                        if ("patch".equals(kind)) uiSettings().applyCode(input);
                        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(labels[which]).setView(input)
                                .setMessage(saved.mode + " · " + addressImpact(kind, address, saved.owner))
                                .setPositiveButton(R.string.address_save,(d,w) ->
                                        saveAnnotation(active, address, kind, input.getText().toString(), saved.revision))
                                .setNegativeButton(android.R.string.cancel,null).show();
                    });
                }).show();
    }

    /** What the user has written at an address, and the program that it belongs to. */
    static final class Annotation {
        final String text, mode;
        final long revision;
        @Nullable final long[] owner;

        Annotation(String text, String mode, long revision, @Nullable long[] owner) {
            this.text = text;
            this.mode = mode;
            this.revision = revision;
            this.owner = owner;
        }
    }

    /** Reads what the user has written at an address, for a dialog that changes it. */
    void readAnnotation(MintSession active, long address, String kind, java.util.function.Consumer<Annotation> then) {
        worker.execute(() -> {
            final Annotation initial;
            try {
                initial = new Annotation(active.annotation(address, kind), active.architectureAt(address),
                        active.programRevision(), active.functionRangeAt(address));
            }
            catch (RuntimeException e) { main.post(() -> showProjectError(e.getMessage())); return; }
            main.post(() -> {
                if (isDestroyed() || active != session) return;
                then.accept(initial);
            });
        });
    }

    /** Reads the variables of a function, for a dialog that changes one of them. */
    void readVariables(MintSession active, long entry, java.util.function.Consumer<List<LocalVariable>> then) {
        busy(true);
        worker.execute(() -> {
            List<LocalVariable> variables = List.of();
            String failure = null;
            try { variables = LocalVariable.parse(active.locals(entry), active.annotation(entry, "locals")); }
            catch (RuntimeException e) { failure = e.getMessage(); }
            final List<LocalVariable> read = variables;
            final String error = failure;
            main.post(() -> {
                if (isDestroyed() || active != session) return;
                busy(false);
                if (error != null) showProjectError(error);
                else then.accept(read);
            });
        });
    }

    /** Saves an annotation, unless the program has changed since the dialog read it at {@code revision}. */
    void saveAnnotation(MintSession active, long address, String kind, String edited, long revision) {
        if (active != session) { showProjectError(getString(R.string.patch_workspace_changed)); return; }
        Runnable save = () -> {
            if (active.programRevision() != revision) throw new IllegalStateException(getString(R.string.edit_stale));
            active.edit(address, kind, edited);
        };
        if ("patch".equals(kind)) applyPatchWithComparison(active, address, edited, false, save);
        else if (kind.equals("function") || kind.equals("data")) mutateStructure(active, save);
        else mutateProject(save);
    }

    void mutateProject(Runnable operation) {
        mutateProject(operation, null);
    }

    private void mutateProject(Runnable operation, @Nullable java.util.function.Supplier<PatchReview> comparison) {
        screen.suspend(true);
        reverseListing = null;
        sourceListing = null;
        busy(true);
        final MintSession active = session;
        submitProjectTask(() -> {
            String failure = null;
            PatchReview report = null;
            try {
                if (active == null || active != model.session()) return;
                if (comparison == null) operation.run();
                else report = comparison.get();
            } catch (java.util.concurrent.CancellationException stopped) {
                failure = getString(R.string.ws_edit_stopped);
            }
            catch (RuntimeException e) { failure = e.getMessage(); }
            final String error = failure;
            final PatchReview completedReport = report;
            main.post(() -> {
                if (isDestroyed() || active != session) return;
                busy(false);
                if (error != null) {
                    screen.resume();
                    showProjectError(error);
                } else {
                    screen.reload();
                    if (completedReport != null) showPatchReview(completedReport);
                }
            });
        });
    }

    static final class PatchReview {
        final MintSession session;
        final long revision;
        final CharSequence report;
        final String staleMessage;
        final boolean canUndo, canExport;

        PatchReview(MintSession session, long revision, CharSequence report, boolean canUndo, boolean canExport,
                    String staleMessage) {
            this.session = session;
            this.revision = revision;
            this.report = report;
            this.canUndo = canUndo;
            this.canExport = canExport;
            this.staleMessage = staleMessage;
        }

        void requireCurrent(MintSession active) {
            if (active != session || active.programRevision() != revision)
                throw new IllegalStateException(staleMessage);
        }
    }

    private void applyPatchWithComparison(MintSession active, long address, String replacement,
                                          boolean assembly, Runnable patch) {
        if (active != session) {
            showProjectError(getString(R.string.patch_workspace_changed));
            return;
        }
        mutateProject(patch, () -> {
            final long patchAddress = assembly ? active.canonicalAddress(address) : address;
            final long[] function = active.functionRangeAt(patchAddress);
            final long originalRevision = active.programRevision();
            final int length = Math.max(PatchComparison.byteCount(replacement),
                    PatchComparison.byteCount(active.annotation(patchAddress, "patch")));
            final String oldBytes = active.patchReviewBytes(patchAddress, length);
            final String[] before = function == null ? new String[2] : patchSnapshot(active, function);
            model.runStructuralEdit(active, patch);
            final long revision = active.programRevision();
            final String newBytes = active.patchReviewBytes(patchAddress, length);
            final String[] after = function == null ? new String[2] : patchSnapshot(active, function);
            final boolean undoable = revision == originalRevision + 1;
            final CharSequence report = patchDialogCode.comparison(patchAddress, oldBytes, newBytes,
                    function, before, after);
            return new PatchReview(active, revision, report, undoable,
                    undoable && !oldBytes.isEmpty() && !newBytes.isEmpty(),
                    getString(R.string.patch_review_stale));
        });
    }

    private void showPatchReview(PatchReview review) {
        var dialog = new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                .setTitle(R.string.patch_comparison_title).setView(patchDialogCode.scrollView(review.report, uiSettings()))
                .setNegativeButton(R.string.patch_close, null);
        if (review.canUndo) dialog.setNeutralButton(R.string.patch_undo, (d, which) -> mutateProject(() -> {
            review.requireCurrent(model.session());
            model.runStructuralEdit(review.session, () -> review.session.undoEdit(false));
        }));
        if (review.canExport) dialog.setPositiveButton(R.string.patch_export_copy, (d, which) -> {
            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("application/octet-stream");
            intent.putExtra(Intent.EXTRA_TITLE, "mint-patched.bin");
            model.pendingReviewedExport = review;
            try {
                startActivityForResult(intent, REVIEWED_PATCH_EXPORT_REQUEST);
            } catch (android.content.ActivityNotFoundException e) {
                model.pendingReviewedExport = null;
                showProjectError(getString(R.string.patch_no_picker));
            }
        });
        dialog.show();
    }

    private String[] patchSnapshot(MintSession active, long[] function) {
        final String listing;
        try {
            StringBuilder rows = new StringBuilder();
            long[] addresses = new long[PAGE];
            int[] sizes = new int[PAGE], flows = new int[PAGE];
            long[] targets = new long[PAGE];
            String[] lines = new String[PAGE];
            long cursor = function[1];
            long end = function[2];
            boolean complete = false;
            for (int page = 0; page < 16 && !complete; ++page) {
                int count = active.listing(cursor, PAGE, addresses, sizes, flows, targets, lines, null);
                for (int i = 0; i < count; ++i) {
                    if (Long.compareUnsigned(addresses[i], end) >= 0) {
                        complete = true;
                        break;
                    }
                    rows.append(Long.toUnsignedString(addresses[i], 16)).append("  ").append(lines[i]).append('\n');
                    cursor = addresses[i] + Math.max(1, sizes[i]);
                }
                complete |= count < PAGE || Long.compareUnsigned(cursor, end) >= 0;
            }
            listing = complete ? rows.toString() : null;
        } catch (RuntimeException e) {
            return new String[]{null, null};
        }
        try {
            return new String[]{listing, active.decompileView(function[0])[0]};
        } catch (RuntimeException e) {
            return new String[]{listing, null};
        }
    }

    private void promptSearch() {
        EditText input = new EditText(this);
        input.setHint(R.string.ws_search_hint);
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_search_title).setView(input)
                .setPositiveButton(R.string.ws_search_button,(dialog,which) -> {
                    search(input.getText().toString());
                }).setNegativeButton(android.R.string.cancel,null).show();
    }

    void search(String query) {
        if (session == null || model.isOpening() || scriptCancel != null) return;
        if (searchCancel != null) searchCancel.set(true);
        final var token = new java.util.concurrent.atomic.AtomicBoolean();
        searchCancel = token;
        showAddressResults(getString(R.string.ws_search_button), active -> active.search(query, token), token);
    }

    private CharSequence linkedCode(CharSequence source) {
        SpannableString result=new SpannableString(source);
        java.util.Map<String,Long> names=new java.util.HashMap<>();
        for(FunctionRow function:functions)if(function.name!=null && function.name.matches("[A-Za-z_][A-Za-z0-9_]*"))names.put(function.name,function.entry);
        java.util.regex.Matcher identifiers=java.util.regex.Pattern.compile("\\b[A-Za-z_][A-Za-z0-9_]*\\b").matcher(source);
        while(identifiers.find()) {
            final Long target=names.get(identifiers.group());
            if(target!=null)result.setSpan(new ClickableSpan(){@Override public void onClick(@NonNull View widget){jumpTo(target);}},identifiers.start(),identifiers.end(),android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        java.util.regex.Matcher matcher=java.util.regex.Pattern.compile("\\b0x[0-9a-fA-F]+\\b").matcher(source);
        while(matcher.find()) {
            try {
                final long target=Long.parseUnsignedLong(matcher.group().substring(2),16);
                result.setSpan(new ClickableSpan(){@Override public void onClick(@NonNull View widget){jumpTo(target);}},matcher.start(),matcher.end(),android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }catch(NumberFormatException ignored){}
        }
        return result;
    }

    private CharSequence linkedSourceRanges(CharSequence code, String anchors, long entry) {
        if (anchors.isEmpty()) return code;
        final android.text.SpannableStringBuilder linked = new android.text.SpannableStringBuilder(code);
        final String plain = code.toString();
        final String[] lines = plain.split("\n", -1);
        final com.ccs.mint.core.SourceMap.Row[] rows =
                com.ccs.mint.core.SourceMap.parse(anchors).rowsByLine(lines.length);
        int offset = 0;
        for (int line = 0; line < lines.length; ++line) {
            final int lineEnd = offset + lines[line].length();
            final com.ccs.mint.core.SourceMap.Row row = rows[line];
            if (row != null && !lines[line].trim().isEmpty()) {
                // Preserve existing call/constant links. The rest of the
                // statement opens the instructions that contributed to it.
                int cursor = offset;
                while (cursor < lineEnd) {
                    final int next = linked.nextSpanTransition(cursor, lineEnd, ClickableSpan.class);
                    if (linked.getSpans(cursor, next, ClickableSpan.class).length == 0) {
                        linked.setSpan(new ClickableSpan() {
                            @Override public void onClick(@NonNull View widget) {
                                if (pane != Pane.C || selected == null || selected.entry != entry) return;
                                openPseudoCListing(entry, row.start, row.end);
                            }

                            @Override public void updateDrawState(@NonNull android.text.TextPaint paint) {
                                // Keep syntax colours and existing symbol-link emphasis.
                            }
                        }, cursor, next, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                    }
                    cursor = next;
                }
            }
            offset = lineEnd + 1;
        }
        return linked;
    }

    private void openPseudoCListing(long entry, long start, long end) {
        sourceListing = new SourceListing(entry, listingAddress, start, end,
                ((View) text.getParent()).getScrollX(), textScroll.getScrollY());
        selectPane(Pane.DISASM);
    }

    private void revealLines(com.ccs.mint.core.SourceMap.Lines found, boolean ir, long generation) {
        CharSequence rendered = text.getText();
        final java.util.BitSet lines = found.lines;
        int first = lines.nextSetBit(0);
        if (first < 0) {
            android.widget.Toast.makeText(this, getString(ir ? R.string.ws_ir_no_mapping : R.string.ws_pseudo_no_mapping),
                    android.widget.Toast.LENGTH_SHORT).show();
            return;
        }
        SpannableString marked = new SpannableString(rendered);
        String source = rendered.toString();
        int firstOffset = -1;
        for (int line = 0, start = 0; start < source.length(); ++line) {
            int newline = source.indexOf('\n', start);
            int end = newline < 0 ? source.length() : newline;
            if (lines.get(line)) {
                if (firstOffset < 0) firstOffset = start;
                if (start < end) marked.setSpan(new android.text.style.BackgroundColorSpan(
                        (dimColour & 0x00ffffff) | 0x33000000), start, end, android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
            start = end + 1;
        }
        if (firstOffset < 0) return;
        text.setText(marked);
        final int target = firstOffset;
        text.getViewTreeObserver().addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener() {
            @Override public boolean onPreDraw() {
                text.getViewTreeObserver().removeOnPreDrawListener(this);
                if (generation == viewGeneration && text.getLayout() != null) {
                    int visualLine = text.getLayout().getLineForOffset(target);
                    textScroll.scrollTo(0, text.getLayout().getLineTop(visualLine));
                }
                return true;
            }
        });
        int last = lines.length();
        String label = ir
                ? getString(found.exact ? R.string.ws_ir_lines : R.string.ws_ir_block, first + 1, last)
                : !found.exact
                ? getString(R.string.ws_pseudo_block, first + 1, last)
                : first + 1 == last
                ? getString(R.string.ws_pseudo_line, last)
                : getString(R.string.ws_pseudo_lines, first + 1, last);
        android.widget.Toast.makeText(this, label, android.widget.Toast.LENGTH_SHORT).show();
    }

    /** Opens the function of the address in another view and marks what belongs to the address. */
    private void showAddressIn(MintSession active, long address, int destination) {
        final long generation = viewGeneration;
        final RecyclerView.LayoutManager layout = list.getLayoutManager();
        final ListingOrigin origin = pane == Pane.DISASM
                ? new ListingOrigin(selected, listingAddress, sourceListing,
                        layout == null ? null : layout.onSaveInstanceState())
                : null;
        worker.execute(() -> {
            final long[] function;
            try { function = active.functionRangeAt(address); }
            catch (RuntimeException e) {
                main.post(() -> {
                    if (!isDestroyed() && active == session && generation == viewGeneration)
                        showProjectError(getString(R.string.ws_pseudo_locate_error, e.getMessage()));
                });
                return;
            }
            main.post(() -> {
                if (isDestroyed() || active != session || generation != viewGeneration) return;
                FunctionRow row = null;
                if (function != null) {
                    for (FunctionRow candidate : functions)
                        if (candidate.entry == function[0]) { row = candidate; break; }
                }
                if (row == null) {
                    showProjectError(getString(R.string.ws_pseudo_no_function));
                    return;
                }
                reverseListing = origin;
                reversePane = destination;
                revealAddress = address;
                selected = row;
                listingAddress = address;
                pendingAddress = row.entry;
                if (!openFunctions.contains(row)) openFunctions.add(row);
                model.rememberSelection(row.entry, listingAddress);
                updateSelectionChip();
                selectPane(destination);
            });
        });
    }

    private void showTypeManager() {
        final MintSession active=session;if(active==null)return;
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(R.string.ws_type_manager)
                .setItems(new String[]{getString(R.string.advanced_types_view), getString(R.string.advanced_types_add), getString(R.string.advanced_types_remove), getString(R.string.advanced_types_header), getString(R.string.advanced_types_import), getString(R.string.advanced_types_signatures)},(d,which) -> {
                    if(which==0){showReport(getString(R.string.advanced_types_report),MintSession::types);return;}
                    if(which==3){showReport(getString(R.string.advanced_types_header_report),MintSession::typesCHeader);return;}
                    if(which==4){pickDocument(LIBRARY_REQUEST);return;}
                    if(which==5){showReport(getString(R.string.advanced_types_signature_report),MintSession::signatureLibrary);return;}
                    EditText input=new EditText(this);
                    input.setHint(which==1?"Packet=struct{length:u32;bytes:u8[16];next:Packet*}":getString(R.string.advanced_types_name));
                    new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(which==1?getString(R.string.advanced_types_define):getString(R.string.advanced_types_remove_title)).setView(input)
                            .setMessage(R.string.edit_type_scope)
                            .setPositiveButton(getString(R.string.advanced_save),(dialog,w) -> {String declaration=input.getText().toString();mutateProject(() -> {if(which==1)active.defineType(declaration);else active.eraseType(declaration);});})
                            .setNegativeButton(android.R.string.cancel,null).show();
                }).show();
    }

    private void openLibrary(Uri uri) {
        final MintSession active=session;if(active==null)return;busy(true);
        worker.execute(()->{
            String result=null,error=null;
            try(java.io.InputStream input=getContentResolver().openInputStream(uri);java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream()) {
                if(input==null)throw new java.io.IOException(getString(R.string.advanced_types_open_error));byte[] buffer=new byte[8192];int n;
                while((n=input.read(buffer))!=-1){if(bytes.size()+n>1024*1024)throw new java.io.IOException(getString(R.string.advanced_types_size_error));bytes.write(buffer,0,n);}
                result=new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8);
                if(!result.startsWith("MINT_TYPES 1 ") && !result.startsWith("MINTSIG 1\n"))throw new java.io.IOException(getString(R.string.advanced_types_format_error));
            }catch(Exception e){error=e.getMessage();}
            final String source=result,failure=error;main.post(()->{
                if(isDestroyed() || active!=session)return;busy(false);if(failure!=null){showProjectError(failure);return;}
                boolean signatures=source.startsWith("MINTSIG ");String preview=source.length()>8192?source.substring(0,8192)+"\n" + getString(R.string.advanced_types_preview_truncated):source;
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(signatures?getString(R.string.advanced_types_signatures_confirm):getString(R.string.advanced_types_merge_confirm))
                        .setView(patchDialogCode.scrollView(new android.text.SpannableStringBuilder(highlighter.code(preview))
                                .append("\n\n").append(getText(R.string.advanced_types_merge_help)), uiSettings()))
                        .setNegativeButton(android.R.string.cancel,null).setPositiveButton(getString(R.string.advanced_import),(d,w)->mutateProject(()->active.importLibrary(source,signatures))).show();
            });
        });
    }
    void showReport(String title,AddressQuery query) {
        final MintSession active=session;if(active==null)return;busy(true);
        // Some report commands also commit changes, such as applying a comparison.
        submitProjectTask(() -> {
            String body;try{body=query.run(active);}catch(RuntimeException e){body=e.getMessage();}
            final String result=body;
            main.post(() -> {
                if(isDestroyed() || active!=session)return;busy(false);
                displayReport(title,result);
            });
        });
    }
    void displayReport(String title,String result) {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(title)
                .setView(reportView(result)).setPositiveButton(R.string.ws_close,null).show();
    }

    private View reportView(String result) {
        TextView view = new TextView(this);
        uiSettings().applyCode(view);
        view.setTextIsSelectable(true);
        view.setText(result == null || result.isEmpty() ? getString(R.string.ws_report_empty) : result);
        android.widget.ScrollView scroll=new android.widget.ScrollView(this);scroll.addView(view);
        return scroll;
    }

    void preparePseudoCExport() {
        if (screen.function() == WorkspaceScreen.NO_FUNCTION) {
            showProjectError(getString(look.text(R.string.ws_pseudo_pick_function)));
            return;
        }
        final MintSession active = session;
        final long entry = screen.function();
        final long generation = viewGeneration;
        busy(true);
        worker.execute(() -> {
            try {
                final MintSession.DecompileView result = active.decompileResult(entry);
                if (!result.status.isUsable()) {
                    final String label = getString(decompileStatusLabel(result.status));
                    throw new IllegalStateException(result.diagnostic.isEmpty()
                            ? label : label + "\n" + result.diagnostic);
                }
                final String report = result.report;
                if (report.isEmpty()) throw new IllegalStateException(getString(look.text(R.string.ws_no_pseudo_report)));
                main.post(() -> {
                    if (isDestroyed() || active != session || generation != viewGeneration) return;
                    busy(false);
                    final Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType("text/plain");
                    intent.putExtra(Intent.EXTRA_TITLE, String.format(Locale.US, "mint-%x-pseudo-c.txt", entry));
                    model.pendingPseudoCExport = report;
                    try {
                        startActivityForResult(intent, PSEUDO_C_EXPORT_REQUEST);
                    } catch (android.content.ActivityNotFoundException e) {
                        model.pendingPseudoCExport = null;
                        showProjectError(getString(R.string.projects_no_picker));
                    }
                });
            } catch (RuntimeException e) {
                main.post(() -> {
                    if (isDestroyed() || active != session || generation != viewGeneration) return;
                    busy(false);
                    showProjectError(getString(look.text(R.string.ws_pseudo_export_failed), e.getMessage()));
                });
            }
        });
    }

    private void writePseudoCReport(Uri destination, @Nullable String report) {
        if (report == null) {
            showProjectError(getString(look.text(R.string.ws_pseudo_export_interrupted)));
            return;
        }
        submitProjectTask(() -> {
            String message;
            try {
                // Same transfer policy as the patched export (state-transactions.md section 6, "Document exports").
                ProjectTransfer.export(this, destination, staged -> java.nio.file.Files.write(staged.toPath(),
                        report.getBytes(java.nio.charset.StandardCharsets.UTF_8), java.nio.file.StandardOpenOption.CREATE_NEW));
                message = getString(look.text(R.string.ws_pseudo_exported));
            } catch (Exception e) {
                message = ProjectTransfer.exportMessage(this, R.string.ws_export_failed, e);
            }
            final String outcome = message;
            main.post(() -> { if (!isDestroyed()) showProjectError(outcome); });
        });
    }

    private void exportPatchedTo(Uri destination) {
        exportPatchedTo(destination, null);
    }

    private void exportPatchedTo(Uri destination, @Nullable PatchReview review) {
        final MintSession active=session;if(active==null)return;busy(true);
        submitProjectTask(() -> {
            String failure=null;
            try {
                // Built and synced privately before the document is opened, then
                // synced, read back and compared. A failure removes a new document,
                // or writes back and verifies the previous content of one the user
                // chose to replace (state-transactions.md section 6, "Document exports").
                ProjectTransfer.export(this, destination, staged -> {
                    if (review != null) {
                        if (active != model.session()) throw new IllegalStateException(getString(R.string.ws_workspace_changed_export));
                        review.requireCurrent(active);
                    }
                    active.exportPatchedCopy(staged.getAbsolutePath());
                });
            }catch(Exception e){failure=ProjectTransfer.exportMessage(this, R.string.ws_export_failed, e);}
            final String error=failure;
            main.post(() -> {if(isDestroyed() || active!=session)return;busy(false);showProjectError(error==null?getString(R.string.ws_patched_exported):error);});
        });
    }

    private void exportProjectTo(Uri destination) {
        final MintSession active=session;
        final java.io.File binary=model.binaryFile();
        if(active==null || binary==null)return;
        final ProjectArchive.Metadata metadata=new ProjectArchive.Metadata(model.name()==null?getString(R.string.ws_binary):model.name(),
                model.rawConfig(),model.selectedAddress(),model.listingAddress(),model.pane());
        busy(true);
        submitProjectTask(() -> {
            String failure=null;
            try {
                if(active!=model.session())throw new java.io.IOException(getString(R.string.ws_workspace_changed_backup));
                // Staged privately, confirmed-empty destination, synced and read
                // back; an unverified destination is removed when the provider allows.
                ProjectArchive.backup(binary.getParentFile(), metadata, getCacheDir(),
                        ProjectTransfer.document(this, destination), new java.util.concurrent.atomic.AtomicBoolean(),
                        ProjectArchive.Checkpoint.NONE);
            } catch (Exception error) {
                failure = ProjectTransfer.backupMessage(this, error);
            }
            final String error=failure;
            main.post(() -> {
                if(isDestroyed() || active!=session)return;busy(false);
                showProjectError(error==null?getString(R.string.ws_backup_ok):error);
            });
        });
    }

    interface AddressQuery { String run(MintSession active); }

    void showReferences(long address) {
        showAddressResults(getString(R.string.ws_references_for, Long.toHexString(address)),active -> active.references(address));
    }

    void showSource(long address) {
        final MintSession active = session;
        if (active == null) return;
        busy(true);
        worker.execute(() -> {
            List<com.ccs.mint.core.SourcePlace> places;
            String error = null;
            try { places = com.ccs.mint.core.SourcePlace.parse(active.sourceNavigation(address)); }
            catch (RuntimeException failure) { places = new ArrayList<>(); error = failure.getMessage(); }
            final List<com.ccs.mint.core.SourcePlace> found = places;
            final String message = error;
            main.post(() -> {
                if (isDestroyed() || active != session) return;
                busy(false);
                if (message != null) showProjectError(message);
                else if (found.isEmpty()) showSourceMessage(getString(R.string.source_title), getString(R.string.source_none));
                else if (found.size() == 1) openSource(active, found.get(0), address);
                else {
                    String[] labels = new String[found.size()];
                    for (int index = 0; index < labels.length; index++) labels[index] = sourceLabel(found.get(index));
                    new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                            .setTitle(R.string.source_ambiguous)
                            .setItems(labels, (dialog, which) -> openSource(active, found.get(which), address))
                            .setNegativeButton(R.string.ws_close, null).show();
                }
            });
        });
    }

    private String sourceLabel(com.ccs.mint.core.SourcePlace place) {
        return place.line == 0 ? place.file : place.file + ":" + place.line;
    }

    private void showSourceMessage(String title, String message) {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(title)
                .setMessage(message).setPositiveButton(R.string.ws_close, null).show();
    }

    private void openSource(MintSession active, com.ccs.mint.core.SourcePlace place, long address) {
        if (place.line == 0) { showSourceMessage(place.file, getString(R.string.source_no_line)); return; }
        List<String> parts = com.ccs.mint.core.SourcePlace.components(place.file);
        if (parts.isEmpty()) { showSourceMessage(sourceLabel(place), getString(R.string.source_unsafe_path)); return; }
        if (place.folder == null || place.relative == null) {
            askForSourceFolder(place, address, getString(R.string.source_choose_folder));
            return;
        }
        busy(true);
        worker.execute(() -> {
            String text = null, error = null;
            try {
                Uri document = SourceFolder.find(getContentResolver(), Uri.parse(place.folder),
                        java.util.Arrays.asList(place.relative.split("/")));
                if (document != null) text = SourceFolder.read(getContentResolver(), document);
            } catch (java.io.IOException | RuntimeException failure) { error = failure.getMessage(); }
            final String content = text;
            final String reason = error;
            main.post(() -> {
                if (isDestroyed() || active != session) return;
                busy(false);
                if (content == null) {
                    askForSourceFolder(place, address, getString(R.string.source_file_missing) + (reason == null ? "" : "\n\n" + reason));
                    return;
                }
                String excerpt = com.ccs.mint.core.SourcePlace.excerpt(content, place.line, 40);
                if (excerpt.isEmpty()) { showSourceMessage(sourceLabel(place), getString(R.string.source_other_version)); return; }
                TextView view = new TextView(this);
                uiSettings().applyCode(view);
                view.setTextIsSelectable(true);
                int margin = Math.round(20 * getResources().getDisplayMetrics().density);
                view.setPadding(margin, margin / 2, margin, 0);
                view.setText(excerpt);
                ScrollView scroll = new ScrollView(this);
                if (uiSettings().wrapLines()) scroll.addView(view);
                else addWideCode(scroll, view);
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(sourceLabel(place))
                        .setView(scroll).setPositiveButton(R.string.ws_close, null)
                        .setNeutralButton(R.string.source_other_folder, (dialog, which) ->
                                askForSourceFolder(place, address, getString(R.string.source_choose_folder))).show();
                // A single source line may occupy several display lines when wrapped.
                int target = excerpt.indexOf("\n▶ ") + 1;
                view.post(() -> {
                    android.text.Layout layout = view.getLayout();
                    if (layout == null) return;
                    int visualLine = layout.getLineForOffset(target);
                    scroll.scrollTo(0, layout.getLineTop(Math.max(0, visualLine - 5)));
                });
            });
        });
    }

    private void askForSourceFolder(com.ccs.mint.core.SourcePlace place, long address, String message) {
        new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(sourceLabel(place))
                .setMessage(message).setNegativeButton(R.string.ws_close, null)
                .setPositiveButton(R.string.source_choose, (dialog, which) -> {
                    pendingSourceFile = place.file;
                    pendingSourceAddress = address;
                    try { startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), SOURCE_FOLDER_REQUEST); }
                    catch (android.content.ActivityNotFoundException missing) { showProjectError(missing.getMessage()); }
                }).show();
    }

    /** Works out which recorded prefix the chosen folder replaces from the file names it contains. */
    private void adoptSourceFolder(Uri tree, String file, long address) {
        final MintSession active = session;
        if (active == null) return;
        busy(true);
        submitProjectTask(() -> {
            String error = null;
            try {
                int matched = SourceFolder.matchingSuffix(getContentResolver(), tree, com.ccs.mint.core.SourcePlace.components(file));
                if (matched == 0) error = getString(R.string.source_not_in_folder);
                else {
                    getContentResolver().takePersistableUriPermission(tree, Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    active.setSourceRoot(com.ccs.mint.core.SourcePlace.prefix(file, matched), tree.toString());
                }
            } catch (RuntimeException failure) { error = failure.getMessage(); }
            final String message = error;
            main.post(() -> {
                if (isDestroyed() || active != session) return;
                busy(false);
                if (message != null) showSourceMessage(file, message); else showSource(address);
            });
        });
    }

    void showMemoryBlocks() {
        final MintSession active=session;if(active==null)return;busy(true);
        worker.execute(()->{
            String body;try{body=active.memoryBlocks();}catch(RuntimeException error){body=error.getMessage();}
            final String report=body;
            main.post(()->{if(isDestroyed()||active!=session)return;busy(false);
                new com.google.android.material.dialog.MaterialAlertDialogBuilder(this)
                    .setTitle(R.string.ws_memory_blocks).setMessage(report)
                    .setNeutralButton(R.string.ws_jump_to_block,(dialog,which)->showAddressResults(getString(R.string.ws_memory_blocks),MintSession::memoryBlocks))
                    .setPositiveButton(R.string.ws_close,null).show();});
        });
    }

    void showAddressResults(String title,AddressQuery query) {
        showAddressResults(title, query, null);
    }

    private void showAddressResults(String title, AddressQuery query,
                                    @Nullable java.util.concurrent.atomic.AtomicBoolean token) {
        final MintSession active = session;
        if (active == null) return;
        busy(true);
        worker.execute(() -> {
            List<String> labels = new ArrayList<>(); List<Long> addresses = new ArrayList<>();
            String diagnostic = getString(R.string.ws_no_results);
            try {
                String body = query.run(active);
                for (String line : body.split("\n")) {
                    String[] parts = line.split("\t",2);
                    if (parts.length != 2) { if (!line.isEmpty()) diagnostic = line; continue; }
                    labels.add("0x"+parts[0]+"  "+parts[1]); addresses.add(Long.parseUnsignedLong(parts[0],16));
                }
            } catch (RuntimeException e) { diagnostic = e.getMessage(); }
            final String message = diagnostic;
            main.post(() -> {
                if (isDestroyed() || isFinishing() || active != session) return;
                if (token != null) {
                    if (searchCancel != token) return;
                    searchCancel = null;
                }
                busy(false);
                if (token != null && token.get()) {
                    appendLog(getString(R.string.ws_search_cancelled));
                    return;
                }
                androidx.appcompat.app.AlertDialog.Builder dialog = new com.google.android.material.dialog.MaterialAlertDialogBuilder(this).setTitle(title);
                if (token != null && labels.size() == 500) dialog.setTitle(R.string.ws_search_limit);
                if (labels.isEmpty()) dialog.setMessage(message);
                else dialog.setItems(labels.toArray(new String[0]),(d,which) -> screen.goTo(addresses.get(which)));
                dialog.setNegativeButton(R.string.ws_close,null).show();
            });
        });
    }

    // ------------------------------------------------------------------ adapter

    /** A row: a monospace body and an optional dimmed trailing note. */
    private static final class Line {
        final String body;
        final String note;
        final long target;
        final FunctionRow function;

        Line(String body, String note, long target, FunctionRow function) {
            this.body = body;
            this.note = note;
            this.target = target;
            this.function = function;
        }
    }

    private final class LineAdapter extends RecyclerView.Adapter<LineHolder> {

        private final List<Line> rows = new ArrayList<>();

        void submit(List<Line> next) {
            rows.clear();
            rows.addAll(next);
            notifyDataSetChanged();
        }

        @NonNull
        @Override
        public LineHolder onCreateViewHolder(@NonNull ViewGroup parent, int type) {
            return new LineHolder(
                    getLayoutInflater().inflate(R.layout.item_line, parent, false), uiSettings());
        }

        @Override
        public void onBindViewHolder(@NonNull LineHolder holder, int position) {
            Line line = rows.get(position);
            if (line.function != null && highlighter.enabled()) {
                // A function row is an address and a name; only the address and the
                // instruction count want dimming, and running the instruction
                // highlighter over a symbol would colour parts of it at random.
                SpannableString span = new SpannableString(
                        line.note == null ? line.body : line.body + "   " + line.note);
                span.setSpan(new ForegroundColorSpan(dimColour), 0, 8, 0);
                if (line.note != null) {
                    span.setSpan(new ForegroundColorSpan(dimColour),
                            line.body.length(), span.length(), 0);
                }
                holder.text.setText(span);
            } else {
                holder.text.setText(highlighter.assembly(line.body, line.note));
            }
            holder.itemView.setOnClickListener(line.function != null
                    ? v -> select(line.function)
                    : line.target != -1 ? v -> jumpTo(line.target) : null);
            holder.itemView.setClickable(line.function != null || line.target != -1);
            holder.itemView.setOnLongClickListener(v -> {
                long address;
                try { address = line.function != null ? line.function.entry
                        : Long.parseUnsignedLong(line.body.split("\\s+",2)[0],16); }
                catch (NumberFormatException e) { return false; }
                editAddress(address);
                return true;
            });
        }

        @Override
        public int getItemCount() { return rows.size(); }
    }

    private static final class LineHolder extends RecyclerView.ViewHolder {
        final TextView text;

        LineHolder(@NonNull View view, UiSettings settings) {
            super(view);
            text = view.findViewById(R.id.line);
            settings.applyCode(text);
            if (settings.compactRows()) {
                int gap = Math.round(3 * view.getResources().getDisplayMetrics().density);
                text.setPadding(text.getPaddingLeft(), gap, text.getPaddingRight(), gap);
            }
            if (settings.wrapLines()) {
                text.setEllipsize(null);
                text.setMaxLines(Integer.MAX_VALUE);
            }
        }
    }
}
