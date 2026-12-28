package com.ccs.mint.ui;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;

import androidx.annotation.MainThread;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.WorkerThread;
import androidx.core.content.FileProvider;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.ccs.mint.R;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The projects of this device and their files in Documents/Mint. Everything that writes a file runs here, one after
 * another and apart from any screen, so a file is finished also when the user has left.
 */
final class Projects {
    /** The tests on a device put another folder here, so that nothing of theirs gets between the projects of the user. */
    static volatile File folder = new File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS), "Mint");
    private static final String SHARED = "shared-projects";

    private static final ExecutorService WORK = Executors.newSingleThreadExecutor();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final MutableLiveData<Integer> CHANGES = new MutableLiveData<>(0);
    private static final Set<String> SAVING = ConcurrentHashMap.newKeySet();
    private static final Map<String, String> FAILURES = new ConcurrentHashMap<>();

    /** Gets the result on the main thread, or the reason why there is none. */
    interface Done<T> {
        void done(@Nullable T result, @Nullable Exception failure);
    }

    /** Changes when the list of the projects should be read again. */
    static LiveData<Integer> changes() { return CHANGES; }

    static boolean isSaving(@Nullable String id) { return id != null && SAVING.contains(id); }

    /** Why the file of a project could not be written the last time, in the words for the user. */
    @Nullable static String failure(@Nullable String id) { return id == null ? null : FAILURES.get(id); }

    /** Since Android 11 an app keeps its own files in Documents without asking. Before that the user has to allow it. */
    static boolean allowed(Context context) {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                || context.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    private static ProjectFiles files() { return new ProjectFiles(folder); }

    /** The place of a file as the user finds it in a file manager. */
    static String path(File file) { return folder.getParentFile().getName() + '/' + folder.getName() + '/' + file.getName(); }

    /** Lets the user choose the app that gets the file. */
    static void send(Activity activity, Uri uri) {
        final Intent send = new Intent(Intent.ACTION_SEND).setType("application/octet-stream").putExtra(Intent.EXTRA_STREAM, uri)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        send.setClipData(ClipData.newRawUri(null, uri));
        activity.startActivity(Intent.createChooser(send, activity.getString(R.string.project_share)));
    }

    @WorkerThread static List<ProjectList.Entry> list(Context context) throws IOException {
        final List<ProjectStore.SavedProject> saved = ProjectStore.savedProjects(context);
        return ProjectList.of(files(), ProjectStore.projectRoot(context), saved);
    }

    /** The name of a new project, with a number when there is a file with that name. */
    @WorkerThread static String freeName(Context context, String wanted) {
        try {
            if (allowed(context)) return files().freeName(wanted);
        } catch (IOException full) {
            // Saving will say what is wrong with the folder.
        }
        return ProjectFiles.fileName(wanted);
    }

    static boolean isFree(Context context, String name) { return !allowed(context) || files().isFree(ProjectFiles.fileName(name)); }

    @WorkerThread static ProjectFiles.Place place(File project) { return files().find(project); }

    /**
     * What the list has for a document that the user picked: the file with the same name and the same content. A copy under
     * another name is another project, because the user would not expect the edits in the file that it was copied from.
     */
    @WorkerThread @Nullable static ProjectList.Entry known(Context context, String name, ProjectArchive.Header header) throws IOException {
        for (ProjectList.Entry entry : list(context))
            if (entry.file != null && entry.file.getName().equalsIgnoreCase(name) && header.isSameVersion(ProjectFiles.header(entry.file))) return entry;
        return null;
    }

    /** The project of a file in the folder, or null when it was not opened yet. */
    @WorkerThread @Nullable static String owner(Context context, File file) throws IOException {
        for (ProjectList.Entry entry : list(context)) if (entry.id != null && file.equals(entry.file)) return entry.id;
        return null;
    }

    /**
     * Reads a project file of the folder into the private storage, where it stays connected to the file. It can be a later
     * version of a project that is there already.
     */
    @WorkerThread static ProjectArchive.Restored read(Context context, File file, @Nullable String replaced, AtomicBoolean cancel) throws Exception {
        try {
            return files().open(file, ProjectStore.projectRoot(context), cancel, WorkspaceViewModel.NATIVE_VALIDATOR,
                    ProjectStore.restoreAdoption(context, replaced));
        } catch (Exception failure) {
            if (cancel.get()) throw failure;
            throw ProjectTransfer.restoreFailure(MintActivity.localized(context), failure);
        }
    }

    /** Brings the file of a project up to date behind the screen. */
    static void save(Context context, String id, Done<File> done) {
        final Context application = context.getApplicationContext();
        run(() -> write(application, id), done);
    }

    /** Writes the files that an earlier process had no time for, and those of projects from before there were files. */
    static void saveLeftovers(Context context, List<ProjectList.Entry> entries) {
        if (!allowed(context)) return;
        for (ProjectList.Entry entry : entries)
            if (entry.isUnsaved() && !isSaving(entry.id) && failure(entry.id) == null) save(context, entry.id, (file, failure) -> {});
    }

    /** The up-to-date file of a project, or a file that is no project here yet, as another app can read it. */
    static void share(Context context, @Nullable String id, @Nullable File file, Done<Uri> done) {
        final Context application = context.getApplicationContext();
        run(() -> FileProvider.getUriForFile(application, application.getPackageName() + ".projects",
                id == null ? file : allowed(application) ? write(application, id) : writeShared(application, id)), done);
    }

    /** The file that a project has now. Since the list was read it can have got its first one. */
    @WorkerThread @Nullable private static File file(ProjectList.Entry entry, @Nullable File project) {
        return project == null ? entry.file : files().find(project).file();
    }

    @WorkerThread @Nullable private static File directory(Context context, ProjectList.Entry entry) throws IOException {
        return entry.id == null ? null : new File(ProjectStore.projectRoot(context), entry.id);
    }

    static void rename(Context context, ProjectList.Entry entry, String name, Done<Void> done) {
        final Context application = context.getApplicationContext();
        run(() -> {
            final File project = directory(application, entry), file = file(entry, project);
            if (file != null) files().rename(file, project, name);
            else if (!isFree(application, name)) throw new ProjectFiles.NameTaken(name);
            if (entry.id != null) keepName(application, entry.id, ProjectFiles.fileName(name));
            return null;
        }, done);
    }

    /** A copy is only a file at first. It becomes a project of its own when it is opened. */
    static void copy(Context context, ProjectList.Entry entry, Done<File> done) {
        final Context application = context.getApplicationContext();
        run(() -> files().copy(entry.id == null ? entry.file : write(application, entry.id)), done);
    }

    /** Removes the project and its file. The result is false when private leftovers stay for the next cleaning. */
    static void delete(Context context, ProjectList.Entry entry, Done<Boolean> done) {
        final Context application = context.getApplicationContext();
        run(() -> {
            final File file = file(entry, directory(application, entry));
            final boolean clean = entry.id == null || ProjectStore.deleteProject(application, entry.id);
            if (entry.id != null) FAILURES.remove(entry.id);
            if (file != null) java.nio.file.Files.deleteIfExists(file.toPath());
            return clean;
        }, done);
    }

    @WorkerThread private static File write(Context context, String id) throws IOException {
        SAVING.add(id);
        changed();
        try {
            final File project = ProjectStore.findProject(context, id).getParentFile();
            final SharedPreferences settings = settings(context, id);
            final File file = files().save(project, metadata(context, id, settings),
                    ProjectStore.savedFacts(settings).at(System.currentTimeMillis()), new AtomicBoolean());
            FAILURES.remove(id);
            // The first file can have got a number, and somebody can have renamed it since.
            keepName(context, id, ProjectFiles.name(file));
            return file;
        } catch (IOException | RuntimeException failure) {
            FAILURES.put(id, ProjectTransfer.saveMessage(MintActivity.localized(context), failure));
            throw failure;
        } finally {
            SAVING.remove(id);
            changed();
        }
    }

    /** For a device that keeps the folder closed: the file goes only where the user sends it. */
    @WorkerThread private static File writeShared(Context context, String id) throws IOException {
        final SharedPreferences settings = settings(context, id);
        final ProjectArchive.Metadata metadata = metadata(context, id, settings);
        final File directory = new File(context.getCacheDir(), SHARED);
        final File[] earlier = directory.listFiles();
        if (earlier != null) for (File file : earlier) file.delete();
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("Cannot create " + directory);
        final File project = ProjectStore.findProject(context, id).getParentFile();
        ProjectArchive.requireSpace(ProjectArchive.savedSpaceRequired(project), directory.getUsableSpace());
        final File file = new File(directory, ProjectFiles.fileName(metadata.name) + ProjectFiles.EXTENSION);
        try (FileOutputStream output = new FileOutputStream(file)) {
            ProjectArchive.writeProject(output, project, metadata, ProjectStore.savedFacts(settings).at(System.currentTimeMillis()), new AtomicBoolean());
        }
        return file;
    }

    private static ProjectArchive.Metadata metadata(Context context, String id, SharedPreferences settings) throws IOException {
        try {
            final String name = settings.getString("name", null);
            return new ProjectArchive.Metadata(name == null ? MintActivity.localized(context).getString(R.string.ws_binary) : name,
                    ProjectStore.savedImportConfig(settings, id), settings.getLong("selected", -1), settings.getLong("listing", 0),
                    settings.getInt("pane", Pane.FUNCTIONS));
        } catch (ClassCastException | IllegalArgumentException damaged) {
            throw new IOException("The settings of the project are damaged", damaged);
        }
    }

    private static void keepName(Context context, String id, String name) {
        final SharedPreferences settings = settings(context, id);
        if (settings.contains("name") && !name.equals(settings.getString("name", null))) settings.edit().putString("name", name).apply();
    }

    private static SharedPreferences settings(Context context, String id) {
        return context.getSharedPreferences("project-" + id, Context.MODE_PRIVATE);
    }

    /** Tells the list to read the projects again. */
    static void changed() { MAIN.post(Projects::announce); }

    @MainThread private static void announce() { CHANGES.setValue(CHANGES.getValue() + 1); }

    /** Runs after everything that was asked for before. */
    static <T> void run(Callable<T> work, @NonNull Done<T> done) {
        WORK.execute(() -> {
            T result = null;
            Exception failure = null;
            try { result = work.call(); }
            catch (Exception | LinkageError reason) { failure = reason instanceof Exception known ? known : new IOException(reason); }
            final T finished = result;
            final Exception reason = failure;
            MAIN.post(() -> {
                done.done(finished, reason);
                announce();
            });
        });
    }

    private Projects() {}
}
