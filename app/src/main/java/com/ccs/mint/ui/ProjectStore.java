package com.ccs.mint.ui;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;

import androidx.annotation.Nullable;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.DirectoryStream;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/** Each project's private input remains available after its document grant ends. */
final class ProjectStore {
    private static final String INPUT_NAME = "input.bin";
    static final String PROGRAM_NAME = "program.mint";
    private static final String LESSON_PREFIX = "lesson-";
    private static final String CLONE_PREFIX = "clone-";
    private static final Map<File, Integer> openProjects = new HashMap<>();

    static final class SavedProject {
        final String id;
        final String name;
        final ProjectDetails details;
        /** What Mint learned about the binary when it opened it. Projects of older versions do not have it yet. */
        final ProjectArchive.Facts facts;
        final long openedAt;
        final boolean canOpen;
        final boolean open;

        SavedProject(String id, String name, ProjectDetails details, ProjectArchive.Facts facts, long openedAt,
                     boolean canOpen, boolean open) {
            this.id = id;
            this.name = name;
            this.details = details;
            this.facts = facts;
            this.openedAt = openedAt;
            this.canOpen = canOpen;
            this.open = open;
        }
    }

    static final class ProjectDetails {
        long bytes;
        long inputBytes;
        long savedAt;
        boolean unusableProgram;
        boolean analyzed;
    }

    /** Prevent removal while a pending or displayed workspace owns the files. */
    static final class Lease implements AutoCloseable {
        private File binary;

        private Lease(File binary) { this.binary = binary; }

        @Override public void close() {
            synchronized (ProjectStore.class) {
                if (binary == null) return;
                int remaining = openProjects.get(binary) - 1;
                if (remaining == 0) openProjects.remove(binary);
                else openProjects.put(binary, remaining);
                binary = null;
            }
        }
    }

    static Lease acquire(Context context, File binary) throws IOException {
        return acquire(projectRoot(context), binary);
    }

    static synchronized Lease acquire(File root, File binary) throws IOException {
        File exact = requirePrivateInput(root, binary);
        openProjects.merge(exact, 1, Integer::sum);
        return new Lease(exact);
    }

    static File requirePrivateInput(Context context, File binary) throws IOException {
        return requirePrivateInput(projectRoot(context), binary);
    }

    private static File requirePrivateInput(File root, File binary) throws IOException {
        if (Files.isSymbolicLink(root.toPath())) throw new IOException("Invalid projects directory");
        root = root.getCanonicalFile();
        binary = binary.getAbsoluteFile();
        File exact = binary.getCanonicalFile();
        File directory = exact.getParentFile();
        if (!INPUT_NAME.equals(exact.getName()) || !exact.isFile() || directory == null ||
                !root.equals(directory.getParentFile()) ||
                Files.isSymbolicLink(binary.toPath()) ||
                Files.isSymbolicLink(binary.getParentFile().toPath())) {
            throw new IOException("Saved input is not a private Mint project");
        }
        return exact;
    }

    static File findProject(Context context, String id) throws IOException {
        return findProject(projectRoot(context), id);
    }

    private static File findProject(File root, String id) throws IOException {
        if (id == null || !id.matches("[a-z0-9:_-]{1,255}")) {
            throw new IOException("Invalid project identifier");
        }
        return requirePrivateInput(root, new File(new File(root, id), INPUT_NAME));
    }

    static boolean isLessonProject(String projectId) {
        return projectId != null && projectId.startsWith(LESSON_PREFIX);
    }

    static String lessonProjectId(String id) {
        return LESSON_PREFIX + id;
    }

    /** Sweeps what an interrupted restore or backup of a dead process left behind,
     * then lists. Transfers still running in this process are never swept. */
    static List<SavedProject> savedProjects(Context context) {
        sweepInterruptedTransfers(context);
        return listSavedProjects(context);
    }

    static void sweepInterruptedTransfers(Context context) {
        try {
            ProjectArchive.sweepRestoreStaging(projectRoot(context), restoreAdoption(context));
        } catch (IOException | RuntimeException inaccessible) {
            // Listing reports the same storage problem; the sweep retries next time.
        }
        File cache = context.getCacheDir();
        if (cache != null) ProjectArchive.sweepBackupStaging(cache);
    }

    /** A restore stage is never a project, including the visible stage names
     * of builds before the hidden prefix. */
    static boolean listable(String id) {
        return !isLessonProject(id) && !ProjectArchive.isRestoreStaging(id);
    }

    /** Settings of a restored project, written before its directory is published. */
    static ProjectArchive.Adoption restoreAdoption(Context context) {
        return new ProjectArchive.Adoption() {
            @Override public void prepare(String id, ProjectArchive.Metadata metadata) throws IOException {
                SharedPreferences.Editor editor = context.getSharedPreferences("project-" + id, Context.MODE_PRIVATE)
                        .edit().clear().putString("name", metadata.name).putLong("selected", metadata.selected)
                        .putLong("listing", metadata.listing).putInt("pane", metadata.pane);
                RawImportConfig raw = metadata.raw;
                if (raw != null) editor.putString("raw_arch", raw.architecture)
                        .putLong("raw_base", raw.baseAddress).putLong("raw_entry", raw.entryAddress);
                if (!editor.commit()) throw new IOException("cannot save restored project settings");
            }

            @Override public void abandon(String id) {
                context.deleteSharedPreferences("project-" + id);
            }
        };
    }

    static List<SavedProject> listSavedProjects(Context context) {
        List<SavedProject> projects = new ArrayList<>();
        File[] directories;
        try {
            directories = projectRoot(context).listFiles(File::isDirectory);
        } catch (IOException inaccessible) {
            return projects;
        }
        if (directories == null) return projects;

        for (File directory : directories) {
            String id = directory.getName();
            if (!listable(id)) continue;
            try {
                File binary = findProject(context, id);
                SharedPreferences preferences = context.getSharedPreferences("project-" + id, Context.MODE_PRIVATE);
                String name;
                long openedAt;
                try { name = preferences.getString("name", null); }
                catch (ClassCastException badName) { name = null; }
                try { openedAt = preferences.getLong("last_opened", 0); }
                catch (ClassCastException badTime) { openedAt = 0; }
                ProjectDetails details = inspectProject(binary.getParentFile().toPath());
                boolean canOpen = !details.unusableProgram;
                try { savedImportConfig(preferences, id); }
                catch (IOException | ClassCastException | IllegalArgumentException badMapping) { canOpen = false; }
                projects.add(new SavedProject(id, name, details, savedFacts(preferences), openedAt, canOpen, isOpen(binary)));
            } catch (IOException inaccessible) {
                // A directory without a private input is not a saved project.
            }
        }
        projects.sort(Comparator.comparingLong((SavedProject project) -> project.details.savedAt)
                .reversed().thenComparing(project -> project.name == null ? "" : project.name)
                .thenComparing(project -> project.id));
        return projects;
    }

    static ProjectArchive.Facts savedFacts(SharedPreferences preferences) {
        try {
            return ProjectArchive.Facts.of(preferences.getString("input", ""), preferences.getString("format", ""),
                    preferences.getString("arch", ""), 0);
        } catch (ClassCastException damaged) {
            return ProjectArchive.Facts.NONE;
        }
    }

    static RawImportConfig savedImportConfig(SharedPreferences preferences, String id) throws IOException {
        String architecture = preferences.getString("raw_arch", null);
        RawImportConfig config = architecture == null ? null : new RawImportConfig(architecture,
                preferences.getLong("raw_base", 0), preferences.getLong("raw_entry", 0));
        if ((id.contains("-raw-") || id.contains("-macho-")) && config == null) {
            throw new IOException("Saved import configuration is missing");
        }
        if (config != null && !id.endsWith(config.projectSuffix())) {
            throw new IOException("Saved raw configuration does not match the project mapping");
        }
        return config;
    }

    static ProjectDetails inspectProject(Path directory) throws IOException {
        ProjectDetails details = new ProjectDetails();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory)) {
            for (Path file : files) {
                BasicFileAttributes attributes;
                try {
                    attributes = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                } catch (NoSuchFileException removed) {
                    continue; // The cache or a temporary file can disappear during an open.
                }
                String name = file.getFileName().toString();
                if (attributes.isRegularFile()) {
                    details.bytes += attributes.size();
                    if (INPUT_NAME.equals(name)) details.inputBytes = attributes.size();
                    if (ProjectArchive.ANALYSIS_FILE.equals(name)) details.analyzed = true;
                }
                if (PROGRAM_NAME.equals(name)) {
                    details.unusableProgram = !attributes.isRegularFile();
                    if (!details.unusableProgram) details.savedAt = attributes.lastModifiedTime().toMillis();
                }
            }
        }
        return details;
    }

    private static synchronized boolean isOpen(File binary) { return openProjects.containsKey(binary); }

    static synchronized boolean deleteProject(Context context, String id) throws IOException {
        boolean cleared = deleteProject(projectRoot(context), id);
        context.deleteSharedPreferences("project-" + id);
        return cleared;
    }

    /**
     * A same-directory rename removes the project in one step. If cleanup
     * fails after that, the private directory stays outside the project list.
     */
    static synchronized boolean deleteProject(File root, String id) throws IOException {
        if (isLessonProject(id)) throw new IOException("Lesson projects cannot be removed here");
        File binary = findProject(root, id);
        if (isOpen(binary)) throw new IOException("Project is open in a workspace");
        Path directory = binary.getParentFile().toPath();
        Path retired = directory.resolveSibling(".deleted-" + UUID.randomUUID());
        Files.move(directory, retired, StandardCopyOption.ATOMIC_MOVE);
        try {
            Files.walkFileTree(retired, new SimpleFileVisitor<Path>() {
                @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attributes)
                        throws IOException {
                    Files.delete(file);
                    return FileVisitResult.CONTINUE;
                }

                @Override public FileVisitResult postVisitDirectory(Path current, IOException failure)
                        throws IOException {
                    if (failure != null) throw failure;
                    Files.delete(current);
                    return FileVisitResult.CONTINUE;
                }
            });
            return true;
        } catch (IOException cleanupFailure) {
            return false;
        }
    }

    /** The project of this file, which is the present one when there is one. */
    static File importBinary(Context context, Uri uri, AtomicBoolean cancelled,
                             @Nullable RawImportConfig rawConfig) throws Exception {
        return copyInput(projectRoot(context), () -> context.getContentResolver().openInputStream(uri),
                cancelled, null, mappingSuffix(rawConfig));
    }

    /** A new project of this file, also when it has others already. */
    static File importAnother(Context context, Uri uri, AtomicBoolean cancelled,
                              @Nullable RawImportConfig rawConfig) throws Exception {
        return copyAnother(projectRoot(context), () -> context.getContentResolver().openInputStream(uri),
                cancelled, mappingSuffix(rawConfig));
    }

    static File importLesson(Context context, String id, String assetPath,
                             AtomicBoolean cancelled) throws Exception {
        if (id == null || !id.matches("[a-z0-9_-]{1,64}")) {
            throw new IOException("Invalid lesson identifier");
        }
        File root = projectRoot(context);
        String projectId = lessonProjectId(id);
        File existing = new File(new File(root, projectId), INPUT_NAME);
        checkCancelled(cancelled);
        if (existing.exists()) return requirePrivateInput(root, existing);
        return copyInput(root, () -> context.getAssets().open(assetPath), cancelled, projectId, "");
    }

    interface InputSource {
        InputStream open() throws IOException;
    }

    static File copyInput(File root, InputSource source, AtomicBoolean cancelled,
                          @Nullable String projectId, String mappingSuffix) throws Exception {
        return copyInput(root, source, cancelled, projectId, mappingSuffix, false);
    }

    static File copyAnother(File root, InputSource source, AtomicBoolean cancelled, String mappingSuffix) throws Exception {
        return copyInput(root, source, cancelled, null, mappingSuffix, true);
    }

    private static File copyInput(File root, InputSource source, AtomicBoolean cancelled, @Nullable String projectId,
                                  String mappingSuffix, boolean another) throws Exception {
        checkCancelled(cancelled);
        if (!root.mkdirs() && !root.isDirectory()) throw new IOException("Cannot create projects directory");
        File temporary = File.createTempFile("import-", ".bin", root);
        try {
            MessageDigest digest = projectId == null ? MessageDigest.getInstance("SHA-256") : null;
            try (InputStream input = source.open(); FileOutputStream output = new FileOutputStream(temporary)) {
                if (input == null) throw new IOException("Cannot read binary");
                byte[] buffer = new byte[65536];
                int read;
                while ((read = input.read(buffer)) != -1) {
                    checkCancelled(cancelled);
                    if (read == 0) continue;
                    if (digest != null) digest.update(buffer, 0, read);
                    output.write(buffer, 0, read);
                }
                output.getFD().sync();
            }
            if (digest != null) {
                projectId = ProjectArchive.hex(digest.digest());
                File present = another ? null : newestOf(root, projectId, mappingSuffix);
                if (present != null) return requirePrivateInput(root, new File(present, INPUT_NAME));
                // A project that was never open holds nothing but the same bytes, so it is as good as a new one.
                if (another && isStarted(new File(root, projectId + mappingSuffix))) projectId = CLONE_PREFIX + UUID.randomUUID();
            }
            // Identical bytes at different bases or under different ISAs keep separate edits.
            return publishInput(root, temporary, projectId + mappingSuffix, cancelled);
        } finally {
            // This temporary belongs to this copy attempt even when the project already exists.
            temporary.delete();
        }
    }

    /** A binary can have several projects. The one with the latest edits is the one to go on with. */
    @Nullable private static File newestOf(File root, String hash, String mappingSuffix) {
        File newest = null;
        File[] projects = root.listFiles(File::isDirectory);
        if (projects != null) for (File project : projects) {
            String id = project.getName();
            boolean sameMapping = mappingSuffix.isEmpty() ? !id.contains("-raw-") && !id.contains("-macho-") : id.endsWith(mappingSuffix);
            if (id.startsWith(".") || !listable(id) || !sameMapping || !isStarted(project) || !hash.equals(ProjectFiles.binary(project))) continue;
            if (newest == null || new File(project, PROGRAM_NAME).lastModified() > new File(newest, PROGRAM_NAME).lastModified())
                newest = project;
        }
        return newest;
    }

    /** A program that is only compared gets a project too. Without a name nobody would know what it is. */
    static void nameWhenNew(Context context, File binary, String file, @Nullable RawImportConfig config) {
        SharedPreferences settings = context.getSharedPreferences("project-" + binary.getParentFile().getName(), Context.MODE_PRIVATE);
        if (settings.contains("name")) return;
        SharedPreferences.Editor editor = settings.edit().putString("name", ProjectFiles.fileName(file)).putString("input", file);
        if (config != null) editor.putString("raw_arch", config.architecture)
                .putLong("raw_base", config.baseAddress).putLong("raw_entry", config.entryAddress);
        editor.apply();
    }

    /** The engine accepted the binary once and wrote its state. */
    static boolean isStarted(File project) { return new File(project, PROGRAM_NAME).exists(); }

    private static synchronized File publishInput(File root, File temporary, String id,
                                                  AtomicBoolean cancelled) throws IOException {
        checkCancelled(cancelled);
        File directory = new File(root, id);
        if (Files.isSymbolicLink(directory.toPath()) ||
                (!directory.mkdir() && (id.startsWith(CLONE_PREFIX) || !directory.isDirectory()))) {
            throw new IOException("Cannot create project");
        }
        File binary = new File(directory, INPUT_NAME);
        if (Files.isSymbolicLink(binary.toPath())) throw new IOException("Invalid saved input");
        if (!binary.exists()) Files.move(temporary.toPath(), binary.toPath(), StandardCopyOption.ATOMIC_MOVE);
        return requirePrivateInput(root, binary);
    }

    static File projectRoot(Context context) throws IOException {
        File root = new File(context.getFilesDir(), "projects");
        if (Files.isSymbolicLink(root.toPath())) throw new IOException("Invalid projects directory");
        return root.getCanonicalFile();
    }

    private static String mappingSuffix(@Nullable RawImportConfig config) {
        return config == null ? "" : config.projectSuffix();
    }

    private static void checkCancelled(AtomicBoolean cancelled) throws IOException {
        if (cancelled.get()) throw new IOException("Import cancelled");
    }

    private ProjectStore() {}
}
