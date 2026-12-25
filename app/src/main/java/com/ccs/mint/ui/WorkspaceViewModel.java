package com.ccs.mint.ui;

import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;

import androidx.annotation.MainThread;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.StringRes;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;
import androidx.lifecycle.ViewModel;

import com.ccs.mint.R;
import com.ccs.mint.core.MintSession;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;

import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Owns the native session and its serial worker, rather than the Activity.
 * Rotation therefore recreates only views; the mapped file and completed
 * analysis remain alive until the workspace is actually discarded.
 */
public final class WorkspaceViewModel extends ViewModel {
    public enum Phase { EMPTY, OPENING, READY, FAILED, CANCELED }

    private enum OpenStage {
        WAITING(R.string.ws_phase_waiting), IMPORTING(R.string.ws_phase_importing),
        CLONING(R.string.ws_phase_cloning), OPENING_LESSON(R.string.ws_phase_opening_lesson),
        READING_PROJECT(R.string.ws_phase_reading_project), RESTORING_ARCHIVE(R.string.ws_phase_restoring_archive),
        OPENING_IMAGE(R.string.ws_phase_opening_image), READING_PROGRAM(R.string.ws_phase_reading_program),
        ANALYZING(R.string.ws_phase_analyzing), PREPARING(R.string.ws_phase_preparing);

        @StringRes final int label;

        OpenStage(@StringRes int label) { this.label = label; }
    }

    private record PreparedProject(MintSession session, ProjectStore.Lease lease) {
        void close() {
            try { session.close(); }
            finally { lease.close(); }
        }
    }

    private static final class OpenRequest {
        final AtomicBoolean cancelled = new AtomicBoolean();
        volatile OpenStage stage = OpenStage.WAITING;
        private MintSession candidate;
        private ProjectStore.Lease lease;
        private boolean prepared;

        void checkCancelled() {
            if (cancelled.get()) throw new CancellationException();
        }

        synchronized void attach(MintSession session, ProjectStore.Lease projectLease) {
            checkCancelled();
            candidate = session;
            lease = projectLease;
        }

        synchronized void detach() {
            candidate = null;
            lease = null;
        }

        synchronized void handOff() {
            checkCancelled();
            prepared = true;
        }

        synchronized PreparedProject takePrepared() {
            if (!prepared) return null;
            PreparedProject ready = new PreparedProject(candidate, lease);
            detach();
            prepared = false;
            return ready;
        }

        synchronized PreparedProject cancel() {
            cancelled.set(true);
            if (prepared) return takePrepared();
            if (candidate != null) candidate.cancelAnalysis();
            return null;
        }

        @StringRes synchronized int phaseLabel() {
            OpenStage current = stage;
            if (current != OpenStage.ANALYZING || candidate == null) return current.label;
            return switch (candidate.analysisPhase()) {
                case IDLE -> R.string.ws_phase_analyzing;
                case RESTORING_CACHE -> R.string.ws_phase_restoring_cache;
                case DISCOVERING -> R.string.ws_phase_discovering;
                case FINALIZING -> R.string.ws_phase_finalizing;
                case SAVING_CACHE -> R.string.ws_phase_saving_cache;
                case READY -> R.string.ws_phase_preparing;
            };
        }

        synchronized int progress() { return candidate == null ? 0 : candidate.progress(); }
    }

    public static final class State {
        public final Phase phase;
        public final String name;
        public final String message;

        State(Phase phase, String name, String message) {
            this.phase = phase;
            this.name = name;
            this.message = message;
        }
    }

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final MutableLiveData<State> state =
            new MutableLiveData<>(new State(Phase.EMPTY, null, null));
    // The main thread owns the active request and publishes the replacement session.
    private volatile OpenRequest pendingOpen;
    private boolean cleared;

    private volatile MintSession session;
    private PreparedProject activeProject;
    // Held only while the document picker is open, including rotation.
    String pendingPseudoCExport;
    WorkspaceActivity.PatchReview pendingReviewedExport;
    private volatile String name;
    private volatile RawImportConfig rawConfig;
    private volatile java.io.File binaryFile;
    private SharedPreferences projectPreferences;

    // Workspace navigation is state too. Keeping it here makes a recreated
    // Activity a new view over the same workspace, rather than a fresh browser.
    private final Object workspaceLock = new Object();
    private long selectedAddress = -1;
    private long listingAddress;
    private int pane = Pane.FUNCTIONS;
    private boolean initialLaunchHandled;
    private final NavigationHistory navigationHistory = new NavigationHistory();
    private final LocationHistory<CodeBrowser.Place> locationHistory = new LocationHistory<>();

    @NonNull
    public LiveData<State> state() { return state; }

    @NonNull
    public ExecutorService worker() { return worker; }

    public MintSession session() { return session; }

    public String name() { return name; }

    @Nullable
    public RawImportConfig rawConfig() { return rawConfig; }

    @Nullable
    public java.io.File binaryFile() { return binaryFile; }

    public long selectedAddress() {
        synchronized (workspaceLock) { return selectedAddress; }
    }

    public long listingAddress() {
        synchronized (workspaceLock) { return listingAddress; }
    }

    public int pane() {
        synchronized (workspaceLock) { return pane; }
    }

    @NonNull
    public NavigationHistory navigationHistory() { return navigationHistory; }

    /** The same for the look that has several windows. */
    @NonNull
    LocationHistory<CodeBrowser.Place> locationHistory() { return locationHistory; }

    /** A look knows nothing of the places that were visited in the other one. */
    void clearHistory() {
        navigationHistory.clear();
        locationHistory.clear();
    }

    public void rememberSelection(long functionAddress, long listing) {
        synchronized (workspaceLock) {
            selectedAddress = functionAddress;
            listingAddress = listing;
            saveNavigation();
        }
    }

    public void rememberPane(int paneId) {
        synchronized (workspaceLock) { pane = paneId; saveNavigation(); }
    }

    public void rememberWorkspace(long functionAddress, long listing, int paneId) {
        synchronized (workspaceLock) {
            selectedAddress = functionAddress;
            listingAddress = listing;
            pane = paneId;
            saveNavigation();
        }
    }

    /** Do not replay the launch after rotation, especially a request to clone. */
    boolean claimInitialLaunch() {
        if (initialLaunchHandled) return false;
        initialLaunchHandled = true;
        return true;
    }

    @MainThread @StringRes
    int openingPhaseLabel() {
        OpenRequest request = pendingOpen;
        return request == null ? 0 : request.phaseLabel();
    }

    public int progress() {
        OpenRequest request = pendingOpen;
        return request == null ? 0 : request.progress();
    }

    private void saveNavigation() {
        if (projectPreferences != null) projectPreferences.edit().putLong("selected",selectedAddress)
                .putLong("listing",listingAddress).putInt("pane",pane).apply();
    }

    @Nullable
    static String lastProjectId(Context context) {
        try {
            String path = context.getSharedPreferences("projects", Context.MODE_PRIVATE).getString("last", null);
            if (path == null) return null;
            return projectId(ProjectStore.requirePrivateInput(context, new File(path)));
        } catch (IOException | ClassCastException ignored) {
            return null;
        }
    }

    @Nullable
    static String lastProjectName(Context context) {
        String id = lastProjectId(context);
        if (id == null) return null;
        try {
            return projectPreferences(context, id).getString("name", null);
        } catch (ClassCastException ignored) {
            return null;
        }
    }

    @Nullable
    String openedProjectId() {
        File binary = binaryFile;
        return binary == null ? null : projectId(binary);
    }

    void openSavedProject(Context context, String id) {
        openInternal(context, OpenStage.READING_PROJECT, (application, cancel) -> {
            File binary = ProjectStore.findProject(application, id);
            SharedPreferences preferences = projectPreferences(application, id);
            RawImportConfig config = ProjectStore.savedImportConfig(preferences, id);
            return new OpenInput(binary, config, preferences.getString("name", "input.bin"), null, true);
        });
    }

    /** Null configuration performs native container detection; non-null is explicit raw. */
    public void open(@NonNull Context context, @NonNull Uri uri, @Nullable RawImportConfig config) {
        openInternal(context, OpenStage.IMPORTING, (application, cancel) -> new OpenInput(
                ProjectStore.importBinary(application, uri, cancel, config), config,
                displayName(application, uri), null));
    }

    void openClone(Context context, Uri uri) {
        openInternal(context, OpenStage.CLONING, (application, cancel) -> new OpenInput(
                ProjectStore.importClone(application, uri, cancel, null), null,
                MintActivity.localized(application).getString(R.string.binary_clone_name,
                        displayName(application, uri)), null));
    }

    void openLesson(Context context, String id, String asset) {
        openInternal(context, OpenStage.OPENING_LESSON, (application, cancel) -> new OpenInput(
                ProjectStore.importLesson(application, id, asset, cancel), null,
                asset.substring(asset.lastIndexOf('/') + 1), null));
    }

    public void importProjectArchive(@NonNull Context context, @NonNull Uri uri) {
        openInternal(context, OpenStage.RESTORING_ARCHIVE, (application, cancel) -> {
            ProjectArchive.Restored restored = restoreArchive(application, uri, cancel, ProjectArchive.Checkpoint.NONE);
            return new OpenInput(restored.binary, restored.metadata.raw, restored.metadata.name, restored.metadata);
        });
    }

    /** The native engine must accept the staged binary and Program before publication. */
    static final ProjectArchive.Validator NATIVE_VALIDATOR = (directory, metadata) -> {
        String path = new File(directory, "input.bin").getAbsolutePath();
        try (MintSession validation = metadata.raw == null ? MintSession.open(path) : metadata.raw.open(path)) {
            validation.attachProject(new File(directory, "program.mint").getAbsolutePath());
        }
    };

    /** Restores an archive document into a new project with its settings. A
     * failure creates no project and carries a message for the user. */
    static ProjectArchive.Restored restoreArchive(Context application, Uri uri, AtomicBoolean cancel,
                                                  ProjectArchive.Checkpoint checkpoint) throws Exception {
        InputStream input = null;
        try {
            input = application.getContentResolver().openInputStream(uri);
            if (input == null) throw new IOException("Cannot read project archive");
            return ProjectArchive.restore(input, new File(application.getFilesDir(), "projects"), cancel,
                    NATIVE_VALIDATOR, ProjectStore.restoreAdoption(application), checkpoint);
        } catch (Exception failure) {
            if (cancel.get()) throw failure;
            throw ProjectTransfer.restoreFailure(MintActivity.localized(application), failure);
        } finally {
            if (input != null) {
                try { input.close(); }
                catch (IOException | RuntimeException ignored) { /* The archive was only read. */ }
            }
        }
    }

    private static String projectId(File binary) {
        return binary.getParentFile().getName();
    }

    private static SharedPreferences projectPreferences(Context context, String id) {
        return context.getSharedPreferences("project-" + id, Context.MODE_PRIVATE);
    }

    private static String displayName(Context context, Uri uri) {
        if ("content".equals(uri.getScheme())) {
            try (Cursor cursor = context.getContentResolver().query(uri,
                    new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    String name = column < 0 ? null : cursor.getString(column);
                    if (name != null && !name.trim().isEmpty()) return name;
                }
            } catch (RuntimeException ignored) {
                // Some providers supply a readable stream without document metadata.
            }
        }
        String name = uri.getLastPathSegment();
        return name == null || name.isEmpty() ? "input.bin" : name;
    }

    private interface InputSource {
        OpenInput prepare(Context context, AtomicBoolean cancel) throws Exception;
    }

    private static final class OpenInput {
        final File binary;
        final RawImportConfig config;
        final String name;
        final ProjectArchive.Metadata restoredArchive;
        final boolean savedProject;

        OpenInput(File binary, RawImportConfig config, String name, ProjectArchive.Metadata restoredArchive) {
            this(binary, config, name, restoredArchive, false);
        }

        OpenInput(File binary, RawImportConfig config, String name, ProjectArchive.Metadata restoredArchive,
                  boolean savedProject) {
            this.binary = binary;
            this.config = config;
            this.name = name;
            this.restoredArchive = restoredArchive;
            this.savedProject = savedProject;
        }
    }

    @MainThread
    private void openInternal(Context context, OpenStage initialStage, InputSource source) {
        if (cleared) return;
        if (pendingOpen != null) discardOpen(pendingOpen);
        OpenRequest request = new OpenRequest();
        pendingOpen = request;
        final Context application = context.getApplicationContext();
        worker.execute(() -> prepareOpen(application, request, initialStage, source));
        state.setValue(new State(Phase.OPENING, null, null));
    }

    private void prepareOpen(Context application, OpenRequest request, OpenStage initialStage, InputSource source) {
        MintSession opened = null;
        ProjectStore.Lease lease = null;
        boolean handedOff = false;
        try {
            request.checkCancelled();
            request.stage = initialStage;
            OpenInput input = source.prepare(application, request.cancelled);
            request.checkCancelled();
            request.stage = OpenStage.OPENING_IMAGE;
            lease = ProjectStore.acquire(application, input.binary);
            String path = input.binary.getAbsolutePath();
            opened = input.config == null ? MintSession.open(path) : input.config.open(path);
            request.attach(opened, lease);
            request.stage = OpenStage.READING_PROGRAM;
            opened.attachProject(new File(input.binary.getParentFile(), "program.mint").getAbsolutePath());
            request.checkCancelled();
            request.stage = OpenStage.ANALYZING;
            opened.analyze();
            request.checkCancelled();
            request.stage = OpenStage.PREPARING;
            SharedPreferences preferences = projectPreferences(application, projectId(input.binary));
            saveConfiguration(input, preferences);
            request.handOff();
            handedOff = true;
            if (!main.post(() -> publishOpen(application, request, input, preferences))) {
                PreparedProject abandoned = request.takePrepared();
                if (abandoned != null) abandoned.close();
            }
        } catch (Exception | LinkageError failure) {
            String reason = failure.getMessage();
            String message = reason == null ? failure.toString() : reason;
            main.post(() -> {
                if (pendingOpen != request) return;
                pendingOpen = null;
                state.setValue(new State(Phase.FAILED, name, message));
            });
        } finally {
            if (!handedOff) {
                request.detach();
                try { if (opened != null) opened.close(); }
                finally { if (lease != null) lease.close(); }
            }
        }
    }

    private static void saveConfiguration(OpenInput input, SharedPreferences preferences) throws IOException {
        if (input.savedProject) return;
        SharedPreferences.Editor editor = preferences.edit().putLong("last_opened", System.currentTimeMillis());
        editor.putString("name", input.name);
        RawImportConfig config = input.config;
        if (config == null) editor.remove("raw_arch").remove("raw_base").remove("raw_entry");
        else editor.putString("raw_arch", config.architecture)
                .putLong("raw_base", config.baseAddress).putLong("raw_entry", config.entryAddress);
        ProjectArchive.Metadata restored = input.restoredArchive;
        if (restored != null) editor.putLong("selected", restored.selected)
                .putLong("listing", restored.listing).putInt("pane", restored.pane);
        if (!editor.commit()) throw new IOException("cannot save project configuration");
    }

    @MainThread
    private void publishOpen(Context application, OpenRequest request, OpenInput input,
                             SharedPreferences preferences) {
        if (pendingOpen != request) return;
        PreparedProject candidate = request.takePrepared();
        pendingOpen = null;
        PreparedProject previous = activeProject;
        activeProject = candidate;
        session = candidate.session();
        name = input.name;
        rawConfig = input.config;
        binaryFile = input.binary;
        synchronized (workspaceLock) {
            projectPreferences = preferences;
            try {
                selectedAddress = preferences.getLong("selected", -1);
                listingAddress = preferences.getLong("listing", 0);
                pane = preferences.getInt("pane", Pane.FUNCTIONS);
            } catch (ClassCastException invalidNavigation) {
                selectedAddress = -1;
                listingAddress = 0;
                pane = Pane.FUNCTIONS;
            }
            clearHistory();
        }
        // A recency timestamp is optional when the saved mapping already exists.
        if (input.savedProject) preferences.edit().putLong("last_opened", System.currentTimeMillis()).apply();
        if (!ProjectStore.isLessonProject(projectId(input.binary))) {
            application.getSharedPreferences("projects", Context.MODE_PRIVATE).edit()
                    .putString("last", input.binary.getAbsolutePath()).apply();
        }
        if (previous != null) worker.execute(previous::close);
        state.setValue(new State(Phase.READY, input.name, null));
    }

    /** Cancels the candidate without invalidating the workspace already shown. */
    @MainThread
    public void cancel() {
        OpenRequest request = pendingOpen;
        if (request == null) return;
        pendingOpen = null;
        discardOpen(request);
        state.setValue(new State(Phase.CANCELED, name, null));
    }

    @MainThread boolean isOpening() { return pendingOpen != null; }

    @MainThread
    private void discardOpen(OpenRequest request) {
        // Queue cleanup of a finished candidate before accepting another open.
        // A worker still using its candidate releases it when that work returns.
        PreparedProject abandoned = request.cancel();
        if (abandoned != null) worker.execute(abandoned::close);
    }

    @Override
    protected void onCleared() {
        cleared = true;
        if (pendingOpen != null) discardOpen(pendingOpen);
        pendingOpen = null;
        // Do not close from the Activity's onDestroy: that callback also runs for
        // rotation. Queue close behind the serial worker so a native call can never
        // observe a freed Session.
        worker.execute(() -> {
            PreparedProject old = activeProject;
            activeProject = null;
            session = null;
            if (old != null) old.close();
        });
        worker.shutdown();
    }
}
