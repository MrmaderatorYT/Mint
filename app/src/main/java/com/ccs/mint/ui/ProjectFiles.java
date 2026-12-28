package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The project files in a folder that the user sees, Documents/Mint: one file for each project, with its analysis.
 *
 * <p>The private directory of a project stays the copy that the engine works on. Its file is written from it as a
 * whole, next to its place, and then renamed, so a file that is there is always complete. A small link in the private
 * directory remembers which file belongs to the project and what it held. With the link Mint sees that somebody
 * renamed, removed or replaced the file, and never writes over a version that it did not write itself.
 */
class ProjectFiles {
    static final String EXTENSION = ".mintproj";
    private static final String PART_START = "mint-", PART_END = EXTENSION + ".part";
    static final String LINK = "project.link", NEXT_LINK = LINK + ".next";
    private static final String LINK_VERSION = "MINT_LINK 1";
    /** In bytes, so that " (1000)" and the endings still fit into the 255 that a file name can have. */
    private static final int MAX_NAME = 200;
    private static final Pattern NUMBERED = Pattern.compile("(.*\\S) \\((\\d{1,4})\\)", Pattern.DOTALL);
    /** Held for a look at a file and its link and for the change of both, not while a file is written. */
    private static final Object LOCK = new Object();
    /** The unfinished files of this process. */
    private static final Set<File> WRITING = new HashSet<>();

    enum State {
        /** The project never had a file, for example because an earlier version of Mint made it. */
        NEW,
        /** The file is gone, or belongs to another project now, or holds a version that does not replace this one. */
        NONE,
        /** The file holds everything that the project does. */
        SAVED,
        /** The project has changes or an analysis that the file does not hold. */
        BEHIND,
        /** Somebody put a later version in the place of the file, and the project has no changes of its own. */
        REPLACED
    }

    record Place(@NonNull State state, @Nullable File file) {
        private static final Place NOWHERE = new Place(State.NONE, null), NOWHERE_YET = new Place(State.NEW, null);
    }

    /** A file of the folder. Without a header it is not a project that this version of Mint can read. */
    record Found(@NonNull File file, @Nullable ProjectArchive.Header header, long size, long time) {}

    /** Which file it is, the version of the project in it, when that version was saved, and what the project was then. */
    private record Link(String file, long size, long time, String binary, String edits, long saved, String stamp) {
        boolean describes(File found) { return found.isFile() && found.length() == size && found.lastModified() == time; }

        boolean describes(@Nullable ProjectArchive.Header header) {
            return header != null && header.binary().equals(binary) && header.edits().equals(edits);
        }

        @Nullable static Link read(File project) {
            try {
                final Path path = project.toPath().resolve(LINK);
                if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > 4096) return null;
                final String[] line = new String(Files.readAllBytes(path), StandardCharsets.US_ASCII).split("\n");
                if (line.length != 8 || !line[0].equals(LINK_VERSION)) return null;
                final String file = new String(Base64.getDecoder().decode(line[1]), StandardCharsets.UTF_8);
                // Only a plain name in the folder: the link is private, but a damaged one must not lead elsewhere.
                if (!file.equals(new File(file).getName()) || !isProjectName(file)) return null;
                return new Link(file, Long.parseLong(line[2]), Long.parseLong(line[3]), line[4], line[5], Long.parseLong(line[6]), line[7]);
            } catch (IOException | RuntimeException damaged) {
                return null;
            }
        }

        void write(File project) throws IOException {
            final Path next = project.toPath().resolve(NEXT_LINK);
            Files.write(next, String.join("\n", LINK_VERSION,
                    Base64.getEncoder().encodeToString(file.getBytes(StandardCharsets.UTF_8)), Long.toString(size),
                    Long.toString(time), binary, edits, Long.toString(saved), stamp).getBytes(StandardCharsets.US_ASCII));
            Files.move(next, project.toPath().resolve(LINK), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        }

        /** The same version of the project in this file. */
        Link in(File file) { return new Link(file.getName(), file.length(), file.lastModified(), binary, edits, saved, stamp); }

        /** Another version of the project in the same file. */
        Link with(ProjectArchive.Header version) { return new Link(file, size, time, binary, version.edits(), version.facts().saved(), stamp); }
    }

    @NonNull final File folder;

    ProjectFiles(@NonNull File folder) { this.folder = folder; }

    /** The name of a project is the name of its file. */
    static String name(File file) { return stem(file.getName()); }

    private static String stem(String file) { return isProjectName(file) ? file.substring(0, file.length() - EXTENSION.length()) : file; }

    static boolean isProjectName(String file) {
        return file.length() > EXTENSION.length() && file.toLowerCase(Locale.ROOT).endsWith(EXTENSION);
    }

    /** The closest name that every storage of Android takes for a file and shows. */
    static String fileName(String name) {
        final StringBuilder out = new StringBuilder();
        int bytes = 0;
        for (int at = 0; at < name.length(); ) {
            int letter = name.codePointAt(at);
            at += Character.charCount(letter);
            if (letter < 0x20 || letter == 0x7f || "\"*/:<>?\\|".indexOf(letter) >= 0 ||
                    letter >= Character.MIN_SURROGATE && letter <= Character.MAX_SURROGATE) letter = '_';
            if ((letter == '.' || Character.isWhitespace(letter)) && out.length() == 0) continue;
            bytes += letter < 0x80 ? 1 : letter < 0x800 ? 2 : letter < 0x10000 ? 3 : 4;
            if (bytes > MAX_NAME) break;
            out.appendCodePoint(letter);
        }
        String clean = stem(out.toString());
        while (!clean.isEmpty() && (clean.endsWith(".") || Character.isWhitespace(clean.charAt(clean.length() - 1))))
            clean = clean.substring(0, clean.length() - 1);
        return clean.isEmpty() ? "project" : clean;
    }

    /** The first name of this kind that no file has. */
    String freeName(String wanted) throws IOException { return freeName(wanted, this::isFree); }

    /** The first name of this kind that is free: "name", "name (2)", "name (3)". */
    static String freeName(String wanted, Predicate<String> free) throws IOException {
        final String clean = fileName(wanted);
        if (free.test(clean)) return clean;
        final Matcher numbered = NUMBERED.matcher(clean);
        final boolean counted = numbered.matches();
        final String base = counted ? numbered.group(1) : clean;
        for (int number = counted ? Integer.parseInt(numbered.group(2)) + 1 : 2; number < 10000; number++) {
            final String name = base + " (" + number + ")";
            if (free.test(name)) return name;
        }
        throw new IOException("No free name for the project file " + clean);
    }

    /** False too when Android does not let Mint look, because then there is something. */
    boolean isFree(String name) { return Files.notExists(place(name).toPath(), LinkOption.NOFOLLOW_LINKS); }

    private File place(String name) { return new File(folder, name + EXTENSION); }

    /** The file of a project and whether it is up to date. A file that was renamed is found and remembered again. */
    Place find(File project) {
        synchronized (LOCK) {
            final Link link = Link.read(project);
            if (link == null) return Place.NOWHERE_YET;
            File file = new File(folder, link.file);
            if (!link.describes(file)) {
                Link found = link;
                final File renamed = renamed(project, link);
                if (renamed != null) {
                    file = renamed;
                } else {
                    final ProjectArchive.Header header = file.isFile() ? header(file) : null;
                    if (header == null || !header.binary().equals(link.binary) || isOfAnother(project, file)) return Place.NOWHERE;
                    if (!link.describes(header)) {
                        final String edits = edits(project);
                        // With the edits of the project it is the last save, and the process ended before the link was written.
                        if (!header.edits().equals(edits))
                            return link.edits.equals(edits) && isLater(header, link, project) ? new Place(State.REPLACED, file) : Place.NOWHERE;
                    }
                    found = link.with(header);
                }
                try { found.in(file).write(project); }
                catch (IOException later) { /* The same search finds the file again. */ }
            }
            return new Place(link.stamp.equals(stamp(project)) ? State.SAVED : State.BEHIND, file);
        }
    }

    /**
     * A version from a backup must not take the place of work that was done after it. The last work on the project is not
     * later than its files, which are new when it was read from a file, and not later than the version that it came from.
     */
    private static boolean isLater(ProjectArchive.Header header, Link link, File project) {
        final long worked = Math.max(new File(project, "program.mint").lastModified(), new File(project, "program.mint.debug").lastModified());
        return header.facts().saved() > Math.min(worked, link.saved);
    }

    @Nullable private File renamed(File project, Link link) {
        final File[] files = folder.listFiles();
        if (files != null) for (File file : files)
            if (isProjectName(file.getName()) && link.describes(file) && link.describes(header(file)) && !isOfAnother(project, file)) return file;
        return null;
    }

    /** A second project of the same program can have a file with the name that the file of this one had. */
    private static boolean isOfAnother(File project, File file) {
        final File[] projects = project.getParentFile().listFiles();
        if (projects != null) for (File other : projects) {
            // What is hidden is not a project yet, or not any more.
            final Link link = other.equals(project) || other.getName().startsWith(".") ? null : Link.read(other);
            if (link != null && link.file.equalsIgnoreCase(file.getName()) && link.describes(file)) return true;
        }
        return false;
    }

    /** The files of the folder that can be seen, in no order. What an interrupted save left is removed. */
    List<Found> files() {
        final List<Found> found = new ArrayList<>();
        final File[] files = folder.listFiles();
        if (files == null) return found;
        for (File file : files) {
            if (file.getName().startsWith(PART_START) && file.getName().endsWith(PART_END)) {
                synchronized (LOCK) { if (!WRITING.contains(file)) file.delete(); }
            } else if (isProjectName(file.getName()) && file.isFile()) {
                found.add(new Found(file, header(file), file.length(), file.lastModified()));
            }
        }
        return found;
    }

    /** Null when this version of Mint cannot read the file. */
    @Nullable static ProjectArchive.Header header(File file) {
        try (InputStream input = new FileInputStream(file)) {
            return ProjectArchive.peek(input);
        } catch (IOException unreadable) {
            return null;
        }
    }

    /**
     * Writes the file of a project when the project has something that the file does not. The first time it gets the
     * name of the project, or that name with a number when there is such a file. Returns the file.
     */
    File save(File project, ProjectArchive.Metadata metadata, ProjectArchive.Facts facts, AtomicBoolean cancel) throws IOException {
        final Place before = find(project);
        if (before.state == State.SAVED || before.state == State.REPLACED) return before.file;
        if (!folder.isDirectory() && !folder.mkdirs() && !folder.isDirectory()) throw new IOException("Cannot create the folder " + folder);
        ProjectArchive.requireSpace(ProjectArchive.savedSpaceRequired(project), folder.getUsableSpace());
        final String stamp = stamp(project);
        final String name = before.file != null ? name(before.file) : freeName(metadata.name);
        final File part = part();
        synchronized (LOCK) { WRITING.add(part); }
        try {
            final String[] version;
            try (OutputStream output = synced(new FileOutputStream(part))) {
                version = ProjectArchive.writeProject(output, project, metadata.named(name), facts, cancel);
            }
            synchronized (LOCK) {
                // Somebody can have renamed, removed or replaced the file while this one was written.
                final Place now = find(project);
                if (now.state == State.REPLACED) return now.file;
                final File file = now.file != null ? now.file : place(freeName(name));
                final Link link = new Link(file.getName(), part.length(), part.lastModified(), version[0], version[1], facts.saved(), stamp);
                // For a new file it is written before too: alone it says nothing, but a file without a link is a second project.
                if (now.file == null) link.write(project);
                Files.move(part.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                link.in(file).write(project);
                return file;
            }
        } finally {
            synchronized (LOCK) {
                WRITING.remove(part);
                part.delete();
            }
        }
    }

    /** Reads a file of the folder into a new private project, which it belongs to from then on. */
    ProjectArchive.Restored open(File file, File projects, AtomicBoolean cancel, ProjectArchive.Validator validator,
                                 ProjectArchive.Adoption adoption) throws Exception {
        final long size = file.length(), time = file.lastModified();
        final ProjectArchive.Header header = header(file);
        final ProjectArchive.Restored restored;
        try (InputStream input = new BufferedInputStream(new FileInputStream(file))) {
            restored = ProjectArchive.restore(input, projects, cancel, (directory, metadata) -> {
                if (validator != null) validator.validate(directory, metadata);
                // The project appears together with its link. When somebody wrote the file meanwhile, it has none and gets a
                // file of its own.
                if (header != null && file.length() == size && file.lastModified() == time)
                    new Link(file.getName(), size, time, header.binary(), header.edits(), header.facts().saved(), stamp(directory)).write(directory);
            }, adoption, ProjectArchive.Checkpoint.NONE);
        }
        final File project = restored.binary.getParentFile();
        // Two workspaces can have read the file at the same time, but it belongs to one project.
        synchronized (LOCK) { if (isOfAnother(project, file)) Files.deleteIfExists(project.toPath().resolve(LINK)); }
        return restored;
    }

    /** Where a file is written before it gets its name. */
    File part() { return new File(folder, PART_START + UUID.randomUUID() + PART_END); }

    /** The hash of the binary of a project, when it is known without reading the binary. */
    @Nullable static String binary(File project) {
        if (project.getName().matches("[0-9a-f]{64}(-.*)?")) return project.getName().substring(0, 64);
        final Link link = Link.read(project);
        return link == null ? null : link.binary;
    }

    /** Gives the file of a project another name, which must be free. */
    File rename(File file, @Nullable File project, String wanted) throws IOException {
        final String name = fileName(wanted);
        synchronized (LOCK) {
            final File target = place(name);
            if (target.equals(file)) return file;
            if (isFree(name)) {
                Files.move(file.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE);
            } else {
                // On a storage that does not tell capitals from small letters the file itself is in the way, and a direct
                // renaming would do nothing.
                if (!target.exists() || !Files.isSameFile(target.toPath(), file.toPath())) throw new NameTaken(name);
                final File between = place(freeName(name));
                Files.move(file.toPath(), between.toPath(), StandardCopyOption.ATOMIC_MOVE);
                Files.move(between.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE);
            }
            final Link link = project == null ? null : Link.read(project);
            if (link != null) new Link(target.getName(), link.size, link.time, link.binary, link.edits, link.saved, link.stamp).write(project);
            return target;
        }
    }

    /** Another file with the same content, under the next free name. */
    File copy(File file) throws IOException {
        ProjectArchive.requireSpace(file.length(), folder.getUsableSpace());
        final File part = part();
        synchronized (LOCK) { WRITING.add(part); }
        try {
            try (InputStream input = new FileInputStream(file); OutputStream output = synced(new FileOutputStream(part))) {
                final byte[] buffer = new byte[65536];
                for (int count; (count = input.read(buffer)) != -1; ) output.write(buffer, 0, count);
            }
            synchronized (LOCK) {
                final File copy = place(freeName(name(file)));
                Files.move(part.toPath(), copy.toPath(), StandardCopyOption.ATOMIC_MOVE);
                return copy;
            }
        } finally {
            synchronized (LOCK) {
                WRITING.remove(part);
                part.delete();
            }
        }
    }

    static final class NameTaken extends IOException {
        NameTaken(String name) { super("There is a project with the name " + name); }
    }

    /** True when the project has nothing that was not in its file the last time. */
    static boolean isUnchanged(File project) {
        final Link link = Link.read(project);
        return link != null && link.edits.equals(edits(project));
    }

    /** What the present version of a project is known by. */
    @Nullable private static String edits(File project) {
        try { return ProjectArchive.edits(project); }
        catch (IOException unreadable) { return null; }
    }

    /** Changes when a file changes that goes into the project file. The engine replaces them and never writes into them. */
    private static String stamp(File project) {
        final StringBuilder out = new StringBuilder();
        for (String name : new String[]{"program.mint", ProjectArchive.ANALYSIS_FILE, "program.mint.debug"}) {
            final File file = new File(project, name);
            out.append(out.length() == 0 ? "" : " ").append(file.length()).append(':').append(file.lastModified());
        }
        return out.toString();
    }

    /** Closing reports what could not be stored. */
    private static OutputStream synced(FileOutputStream file) {
        return new BufferedOutputStream(new FilterOutputStream(file) {
            @Override public void write(byte[] data, int offset, int length) throws IOException { file.write(data, offset, length); }

            @Override public void close() throws IOException {
                try (file) { if (file.getChannel().isOpen()) file.getFD().sync(); }
            }
        }, 65536);
    }
}
