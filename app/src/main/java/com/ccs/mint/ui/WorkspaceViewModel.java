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
        OPENING_LESSON(R.string.ws_phase_opening_lesson),
        READING_PROJECT(R.string.ws_phase_reading_project), RESTORING_ARCHIVE(R.string.ws_phase_restoring_archive),
        OPENING_IMAGE(R.string.ws_phase_opening_image), READING_PROGRAM(R.string.ws_phase_reading_program),
        ANALYZING(R.string.ws_phase_analyzing), PREPARING(R.string.ws_phase_preparing);

        @StringRes final int label;

        OpenStage(@StringRes int label) { this.label = label; }
    }

    private record PreparedProject(MintSession session, ProjectStore.Lease lease, OpenRequest request) {
        void close() {
            try { session.close(); }
            finally {
                lease.close();
                Projects.changed();
            }
        }
    }

    private static final class OpenRequest {
        final AtomicBoolean cancelled = new AtomicBoolean();
        volatile OpenStage stage = OpenStage.WAITING;
        /** Known as soon as the project can be opened again from its private directory alone. */
        @Nullable volatile String project;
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
            PreparedProject ready = new PreparedProject(candidate, lease, this);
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
    /** Closes the window of this workspace. */
    private Runnable close = () -> {};
    // Held only while the document picker is open, including rotation.
    String pendingPseudoCExport;
    WorkspaceActivity.PatchReview pendingReviewedExport;
    /** What was said last about the project file, so that every pause and every rotation does not say it again. */
    @Nullable String projectFileMessage;
    private volatile String name;
    private volatile RawImportConfig rawConfig;
    private volatile java.io.File binaryFile;
    private SharedPreferences projectPreferences;
    private Context storage;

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

    /** The application whose private storage the opened project is in. */
    @Nullable @MainThread
    Context storage() { return storage; }

    @Nullable
    String openedProjectId() {
        File binary = binaryFile;
        return binary == null ? null : projectId(binary);
    }

    /**
     * What to open when Android ends the process and the user comes back: also a project whose first analysis still runs,
     * because the request that made it would make a second one.
     */
    @Nullable @MainThread
    String projectToRestore() {
        OpenRequest opening = pendingOpen;
        return binaryFile == null && opening != null ? opening.project : openedProjectId();
    }

    void openSavedProject(Context context, String id) {
        openInternal(context, OpenStage.READING_PROJECT, (application, request) -> savedProject(application, id, request));
    }

    /** Opens a file of the folder with the projects. */
    void openProjectFile(Context context, File file) {
        openInternal(context, OpenStage.RESTORING_ARCHIVE, (application, request) -> {
            // The list that showed it as new can be older than its project.
            String known = Projects.owner(application, file);
            return known == null ? projectFile(application, file, null, request) : savedProject(application, known, request);
        });
    }

    /**
     * Opens what the user picked: a project file, or the project of a binary, which is new when there is none yet.
     * Null configuration performs native container detection; non-null is explicit raw.
     */
    public void open(@NonNull Context context, @NonNull Uri uri, @Nullable RawImportConfig config) {
        openInternal(context, OpenStage.IMPORTING, (application, request) -> {
            ProjectArchive.Header header = config == null ? projectHeader(application, uri) : null;
            if (header != null) {
                ProjectList.Entry known = Projects.known(application, displayName(application, uri), header);
                return known == null ? foreignProject(application, uri, request)
                        : known.id == null ? projectFile(application, known.file, null, request) : savedProject(application, known.id, request);
            }
            File binary = ProjectStore.importBinary(application, uri, request.cancelled, config);
            boolean started = ProjectStore.isStarted(binary.getParentFile());
            if (started && projectPreferences(application, projectId(binary)).contains("name"))
                return savedProject(application, projectId(binary), request);
            String file = displayName(application, uri);
            return new OpenInput(binary, config, Projects.freeName(application, file), file, null, false, !started);
        });
    }

    /** Makes a new project of a binary, also when the binary has others already. */
    void create(Context context, Uri uri, String name, @Nullable RawImportConfig config) {
        openInternal(context, OpenStage.IMPORTING, (application, request) -> OpenInput.created(
                ProjectStore.importAnother(application, uri, request.cancelled, config), config,
                Projects.freeName(application, name), displayName(application, uri), null));
    }

    void openLesson(Context context, String id, String asset) {
        openInternal(context, OpenStage.OPENING_LESSON, (application, request) -> {
            String file = asset.substring(asset.lastIndexOf('/') + 1);
            return new OpenInput(ProjectStore.importLesson(application, id, asset, request.cancelled), null, file, file, null, false, false);
        });
    }

    public void importProjectArchive(@NonNull Context context, @NonNull Uri uri) {
        openInternal(context, OpenStage.RESTORING_ARCHIVE, (application, request) -> foreignProject(application, uri, request));
    }

    /** A project of this device. When a later version replaced its file and nothing was changed here since, the file is what counts. */
    private static OpenInput savedProject(Context application, String id, OpenRequest request) throws Exception {
        File binary = ProjectStore.findProject(application, id);
        ProjectFiles.Place place = Projects.place(binary.getParentFile());
        if (place.state() == ProjectFiles.State.REPLACED) {
            try {
                return projectFile(application, place.file(), id, request);
            } catch (IOException damaged) {
                request.checkCancelled();
                request.stage = OpenStage.READING_PROJECT;
            }
        } else if (place.state() == ProjectFiles.State.NONE) {
            // The process ended while the later version was opening. It is a project already, and it has the file.
            for (ProjectStore.SavedProject later : ProjectStore.listSavedProjects(application))
                if (id.equals(later.replaces)) return savedProject(application, later.id, request);
        }
        SharedPreferences preferences = projectPreferences(application, id);
        RawImportConfig config = ProjectStore.savedImportConfig(preferences, id);
        String name = place.file() != null ? ProjectFiles.name(place.file()) : preferences.getString("name", "input.bin");
        // A project of an older version has only the name of its binary.
        return new OpenInput(binary, config, name, preferences.getString("input", name), null, true, false);
    }

    /** A file of the folder, which can be a later version of a project that is here already. */
    private static OpenInput projectFile(Context application, File file, @Nullable String replaced, OpenRequest request) throws Exception {
        request.stage = OpenStage.RESTORING_ARCHIVE;
        ProjectArchive.Restored restored = Projects.read(application, file, replaced, request.cancelled);
        return OpenInput.created(restored.binary, restored.metadata.raw, ProjectFiles.name(file), restored.facts.input(), restored.metadata);
    }

    /** A project from anywhere else. It gets a file of its own in the folder. */
    private static OpenInput foreignProject(Context application, Uri uri, OpenRequest request) throws Exception {
        request.stage = OpenStage.RESTORING_ARCHIVE;
        ProjectArchive.Restored restored = restoreArchive(application, uri, request.cancelled, ProjectArchive.Checkpoint.NONE);
        String file = displayName(application, uri);
        return OpenInput.created(restored.binary, restored.metadata.raw,
                Projects.freeName(application, ProjectFiles.isProjectName(file) ? file : restored.metadata.name),
                restored.facts.input(), restored.metadata);
    }

    /** Null when the file is not a project. */
    @Nullable private static ProjectArchive.Header projectHeader(Context application, Uri uri) throws IOException {
        try (InputStream input = application.getContentResolver().openInputStream(uri)) {
            return input == null ? null : ProjectArchive.peek(input);
        } catch (ProjectArchive.UnsupportedVersion newer) {
            throw new IOException(MintActivity.localized(application).getString(R.string.project_newer), newer);
        }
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

    static String displayName(Context context, Uri uri) {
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
        OpenInput prepare(Context context, OpenRequest request) throws Exception;
    }

    private static final class OpenInput {
        final File binary;
        final RawImportConfig config;
        final String name;
        /** The name of the binary where it came from. */
        final String file;
        final ProjectArchive.Metadata restoredArchive;
        /** Its settings are there already. */
        final boolean savedProject;
        /** Made for this opening, so nothing of it stays when the opening fails. */
        final boolean created;

        OpenInput(File binary, RawImportConfig config, String name, String file, ProjectArchive.Metadata restoredArchive,
                  boolean savedProject, boolean created) {
            this.binary = binary;
            this.config = config;
            this.name = name;
            this.file = file;
            this.restoredArchive = restoredArchive;
            this.savedProject = savedProject;
            this.created = created;
        }

        static OpenInput created(File binary, RawImportConfig config, String name, String file, ProjectArchive.Metadata restoredArchive) {
            return new OpenInput(binary, config, name, file, restoredArchive, false, true);
        }
    }

    @MainThread
    private void openInternal(Context context, OpenStage initialStage, InputSource source) {
        if (cleared) return;
        if (pendingOpen != null) discardOpen(pendingOpen);
        OpenRequest request = new OpenRequest();
        pendingOpen = request;
        final Context application = context.getApplicationContext();
        final File shown = binaryFile;
        worker.execute(() -> prepareOpen(application, request, initialStage, source, shown));
        state.setValue(new State(Phase.OPENING, null, null));
    }

    private void prepareOpen(Context application, OpenRequest request, OpenStage initialStage, InputSource source, @Nullable File shown) {
        MintSession opened = null;
        ProjectStore.Lease lease = null;
        OpenInput input = null;
        boolean handedOff = false;
        try {
            request.checkCancelled();
            request.stage = initialStage;
            input = source.prepare(application, request);
            request.checkCancelled();
            if (input.binary.equals(shown)) {
                main.post(() -> stay(request));
                return;
            }
            request.stage = OpenStage.WAITING;
            lease = ProjectStore.acquire(application, input.binary, request.cancelled, () -> main.post(() -> giveAway(request)));
            request.stage = OpenStage.OPENING_IMAGE;
            String path = input.binary.getAbsolutePath();
            opened = input.config == null ? MintSession.open(path) : input.config.open(path);
            request.attach(opened, lease);
            request.stage = OpenStage.READING_PROGRAM;
            // Attaching writes the Program, and then the list has the project. If the process ends before the analysis does,
            // it must have its name and its mapping.
            SharedPreferences preferences = projectPreferences(application, projectId(input.binary));
            ProjectArchive.Facts learned = facts(opened, input);
            saveConfiguration(input, learned, preferences);
            request.project = projectId(input.binary);
            opened.attachProject(new File(input.binary.getParentFile(), "program.mint").getAbsolutePath());
            request.checkCancelled();
            request.stage = OpenStage.ANALYZING;
            opened.analyze();
            request.checkCancelled();
            request.stage = OpenStage.PREPARING;
            request.handOff();
            handedOff = true;
            final OpenInput ready = input;
            if (!main.post(() -> publishOpen(application, request, ready, learned, preferences))) {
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
                finally {
                    if (lease != null) lease.close();
                    if (input != null && input.created) discard(application, projectId(input.binary));
                    // The list can have read the project while it was still opening.
                    Projects.changed();
                }
            }
        }
    }

    @MainThread
    void whenGivenAway(Runnable close) { this.close = close; }

    /**
     * The user opens the project of this request in another window. That is also the case when this window was left a
     * moment ago and Android has not removed it yet. The other one waits until the project is closed here.
     */
    @MainThread
    private void giveAway(OpenRequest request) {
        if (cleared) return;
        if (pendingOpen == request) {
            pendingOpen = null;
            discardOpen(request);
        } else if (activeProject != null && activeProject.request() == request) {
            final PreparedProject given = activeProject;
            activeProject = null;
            binaryFile = null;
            synchronized (workspaceLock) { projectPreferences = null; }
            // Edits that still wait for the worker come first, and they are made only while this is the session.
            worker.execute(() -> {
                session = null;
                given.close();
            });
        } else {
            return;
        }
        // While it was opening, the window can have shown another project, and then it goes on with that one.
        state.setValue(new State(activeProject == null ? Phase.EMPTY : Phase.CANCELED, name, null));
        if (activeProject == null) close.run();
    }

    /** The user picked the project that this workspace shows. A second session of it would not know the edits of the first. */
    @MainThread
    private void stay(OpenRequest request) {
        if (pendingOpen != request) return;
        pendingOpen = null;
        state.setValue(new State(Phase.READY, name, null));
    }

    /** Removes a project that never opened. It would only be a row in the list that leads nowhere. */
    private static void discard(Context application, String id) {
        try { ProjectStore.deleteProject(application, id); }
        catch (IOException inUse) { /* Another workspace has it open or waits for it. */ }
    }

    private static ProjectArchive.Facts facts(MintSession opened, OpenInput input) {
        String format = "", architecture = "";
        if (input.config != null && !input.config.machOSlice) {
            format = "raw";
            architecture = input.config.decoderId();
        } else {
            for (String row : opened.imageSummary().split("\n")) {
                if (row.startsWith("format=")) format = row.substring("format=".length()).trim();
                else if (row.startsWith("arch=")) architecture = row.substring("arch=".length()).trim();
            }
        }
        return ProjectArchive.Facts.of(input.file, format, architecture, 0);
    }

    private static SharedPreferences.Editor describe(SharedPreferences.Editor editor, OpenInput input, ProjectArchive.Facts facts) {
        return editor.putLong("last_opened", System.currentTimeMillis()).putString("name", input.name)
                .putString("input", facts.input()).putString("format", facts.format()).putString("arch", facts.architecture());
    }

    private static void saveConfiguration(OpenInput input, ProjectArchive.Facts facts, SharedPreferences preferences) throws IOException {
        if (input.savedProject) return;
        SharedPreferences.Editor editor = describe(preferences.edit(), input, facts);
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
    private void publishOpen(Context application, OpenRequest request, OpenInput input, ProjectArchive.Facts learned,
                             SharedPreferences preferences) {
        if (pendingOpen != request) return;
        PreparedProject candidate = request.takePrepared();
        pendingOpen = null;
        PreparedProject previous = activeProject;
        activeProject = candidate;
        session = candidate.session();
        name = input.name;
        projectFileMessage = null;
        rawConfig = input.config;
        binaryFile = input.binary;
        storage = application;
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
        // What the list shows is optional when the saved mapping already exists.
        if (input.savedProject) describe(preferences.edit(), input, learned).apply();
        if (previous != null) worker.execute(previous::close);
        // After that, because the earlier version can be the project that this workspace had open.
        String replaced = ProjectStore.replaced(preferences);
        if (replaced != null) worker.execute(() -> ProjectStore.replace(application, preferences, replaced));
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
