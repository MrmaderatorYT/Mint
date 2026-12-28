package com.ccs.mint.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.File;
import java.text.Collator;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** What the start window lists: every project once, whether it was opened on this device or is only a file so far. */
final class ProjectList {
    enum Order { RECENT, NAME, SIZE }

    static final class Entry {
        /** The private directory of the project, or null for a file that was not opened here yet. */
        @Nullable final String id;
        /** The file in the folder of the projects, or null while there is none. */
        @Nullable final File file;
        @NonNull final String name;
        @NonNull final ProjectArchive.Facts facts;
        @NonNull final ProjectFiles.State state;
        /** Of the binary, or of the whole file when nothing is known about it. */
        final long size;
        /** When it was opened here the last time, or else when its file changed. */
        final long time;
        final boolean analyzed;
        /** False for a binary that Mint only copied. There is nothing yet that a file could hold. */
        final boolean started;
        /** False when it is damaged or needs a newer Mint. */
        final boolean readable;
        /** A workspace has it open now. */
        final boolean open;
        /** The hash of the binary, when it is known. */
        @Nullable final String binary;

        private Entry(@Nullable String id, @Nullable File file, String name, ProjectArchive.Facts facts, ProjectFiles.State state,
                      long size, long time, boolean analyzed, boolean started, boolean readable, boolean open, @Nullable String binary) {
            this.id = id;
            this.file = file;
            this.name = name;
            this.facts = facts;
            this.state = state;
            this.size = size;
            this.time = time;
            this.analyzed = analyzed;
            this.started = started;
            this.readable = readable;
            this.open = open;
            this.binary = binary;
        }

        private static Entry of(ProjectStore.SavedProject project, ProjectFiles.State state, @Nullable File file, @Nullable String binary) {
            final String name = file != null ? ProjectFiles.name(file)
                    : project.name != null && !project.name.trim().isEmpty() ? project.name
                    // Only a project that lost its settings has none.
                    : project.id.substring(0, Math.min(project.id.length(), 12));
            return new Entry(project.id, file, name, project.facts, state, project.details.inputBytes,
                    Math.max(project.openedAt, project.details.savedAt), project.details.analyzed, project.details.savedAt > 0,
                    project.canOpen, project.open, binary);
        }

        private static Entry of(ProjectFiles.Found found) {
            final ProjectArchive.Header header = found.header();
            return new Entry(null, found.file(), ProjectFiles.name(found.file()), header == null ? ProjectArchive.Facts.NONE : header.facts(),
                    ProjectFiles.State.SAVED, header == null ? found.size() : header.binarySize(), found.time(),
                    header != null && header.analyzed(), true, header != null, false, header == null ? null : header.binary());
        }

        /** It has something that no file holds, and nobody works on it now who would save it later. */
        boolean isUnsaved() {
            return started && readable && !open && (state == ProjectFiles.State.BEHIND || state == ProjectFiles.State.NEW);
        }

        boolean isSame(Entry other) { return id != null ? id.equals(other.id) : other.id == null && file.equals(other.file); }
    }

    /** The projects of the private storage with their files, and the files that belong to none of them. */
    static List<Entry> of(ProjectFiles files, File root, List<ProjectStore.SavedProject> saved) {
        final Map<File, ProjectFiles.Found> others = new LinkedHashMap<>();
        for (ProjectFiles.Found found : files.files()) others.put(found.file(), found);
        final List<Entry> entries = new ArrayList<>();
        final Map<ProjectStore.SavedProject, File> replaced = new LinkedHashMap<>();
        for (ProjectStore.SavedProject project : saved) {
            final File directory = new File(root, project.id);
            final ProjectFiles.Place place = files.find(directory);
            if (place.state() == ProjectFiles.State.REPLACED) {
                replaced.put(project, place.file());
                continue;
            }
            final File shown = place.file() == null ? null : take(others, place.file());
            entries.add(Entry.of(project, place.state(), shown == null ? place.file() : shown, ProjectFiles.binary(directory)));
        }
        // Two projects can have had this file one after the other. The new version stands for one of them.
        replaced.forEach((project, file) -> {
            final File own = take(others, file);
            entries.add(Entry.of(project, own != null ? ProjectFiles.State.REPLACED : ProjectFiles.State.NONE, own,
                    ProjectFiles.binary(new File(root, project.id))));
        });
        for (ProjectFiles.Found found : others.values()) entries.add(Entry.of(found));
        return entries;
    }

    /** Takes a file out of the others. The storage finds it by any capitals, and the folder tells which ones it has. */
    @Nullable private static File take(Map<File, ProjectFiles.Found> others, File file) {
        if (others.remove(file) != null) return file;
        for (File other : others.keySet()) {
            if (!other.getName().equalsIgnoreCase(file.getName())) continue;
            others.remove(other);
            return other;
        }
        return null;
    }

    /** The entries that have all words of the query in their name, their binary, format or processor. */
    static List<Entry> arranged(List<Entry> entries, String query, Order order, Locale language) {
        final String[] words = query.trim().toLowerCase(Locale.ROOT).split("\\s+");
        final List<Entry> shown = new ArrayList<>();
        for (Entry entry : entries) {
            final String text = String.join("\n", entry.name, entry.facts.input(), entry.facts.format(), entry.facts.architecture())
                    .toLowerCase(Locale.ROOT);
            boolean fits = true;
            for (String word : words) fits &= text.contains(word);
            if (fits) shown.add(entry);
        }
        final Collator names = Collator.getInstance(language);
        final Comparator<Entry> byName = (first, second) -> names.compare(first.name, second.name);
        shown.sort(switch (order) {
            case NAME -> byName;
            case SIZE -> Comparator.comparingLong((Entry entry) -> entry.size).reversed().thenComparing(byName);
            case RECENT -> Comparator.comparingLong((Entry entry) -> entry.time).reversed().thenComparing(byName);
        });
        return shown;
    }

    private ProjectList() {}
}
