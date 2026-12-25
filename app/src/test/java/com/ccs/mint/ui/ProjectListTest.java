package com.ccs.mint.ui;

import static org.junit.Assert.*;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

/** What the start window lists, and in which order. */
public final class ProjectListTest {
    @Rule public final TemporaryFolder temporary = new TemporaryFolder();
    private final List<ProjectStore.SavedProject> saved = new ArrayList<>();
    private ProjectFiles files;
    private File root;

    @Before public void before() throws Exception {
        root = temporary.newFolder("projects");
        files = new ProjectFiles(temporary.newFolder("Mint"));
    }

    private File project(String id, String name, String format, int size, long opened) throws IOException {
        final File directory = new File(root, id);
        assertTrue(directory.mkdir());
        Files.write(new File(directory, "input.bin").toPath(), id.repeat(size).substring(0, size).getBytes(StandardCharsets.UTF_8));
        Files.write(new File(directory, "program.mint").toPath(), "edits".getBytes(StandardCharsets.UTF_8));
        saved.add(new ProjectStore.SavedProject(id, name, ProjectStore.inspectProject(directory.toPath()),
                new ProjectArchive.Facts(name, format, "arm64", 0), Long.MAX_VALUE - 1000 + opened, true, false, null));
        return directory;
    }

    private File save(File project, String name) throws IOException {
        final long later = new File(project, "program.mint").lastModified() + 5000;
        return files.save(project, new ProjectArchive.Metadata(name, null, 0, 0, 0), new ProjectArchive.Facts(name, "ELF64", "arm64", later), new AtomicBoolean());
    }

    private List<ProjectList.Entry> entries() { return ProjectList.of(files, root, saved); }

    private static List<String> names(List<ProjectList.Entry> entries) {
        return entries.stream().map(entry -> entry.name).collect(Collectors.toList());
    }

    private List<String> arranged(String query, ProjectList.Order order) {
        return names(ProjectList.arranged(entries(), query, order, Locale.forLanguageTag("uk")));
    }

    @Test public void everyProjectIsThereOnce() throws Exception {
        final File first = project("first", "first.so", "ELF64", 10, 1);
        final File file = save(first, "first.so");
        project("second", "second.exe", "PE32+", 20, 2);
        final File other = files.copy(file);

        final List<ProjectList.Entry> entries = entries();
        assertEquals(3, entries.size());
        final ProjectList.Entry connected = entries.get(0), privately = entries.get(1), unopened = entries.get(2);
        assertEquals("first", connected.id);
        assertEquals(file, connected.file);
        assertEquals(ProjectFiles.State.SAVED, connected.state);
        assertFalse(connected.isUnsaved());
        assertEquals(10, connected.size);

        assertEquals("second", privately.id);
        assertNull(privately.file);
        assertEquals(ProjectFiles.State.NEW, privately.state);
        assertTrue(privately.isUnsaved());

        assertNull(unopened.id);
        assertEquals(other, unopened.file);
        assertEquals("first.so (2)", unopened.name);
        assertEquals("ELF64", unopened.facts.format());
        assertEquals(10, unopened.size);
        assertTrue(unopened.readable);
        assertFalse(unopened.isUnsaved());
        // Both hold the same binary.
        assertEquals(connected.binary, unopened.binary);
    }

    @Test public void theFileGivesTheNameAndADamagedOneIsShownToo() throws Exception {
        final File file = save(project("first", "first.so", "ELF64", 10, 1), "first.so");
        assertTrue(file.renameTo(new File(files.folder, "renamed.mintproj")));
        Files.write(new File(files.folder, "broken.mintproj").toPath(), new byte[7]);
        final List<ProjectList.Entry> entries = entries();
        assertEquals(List.of("renamed", "broken"), names(entries));
        assertFalse(entries.get(1).readable);
        assertEquals(7, entries.get(1).size);
        assertNull(entries.get(1).binary);
    }

    /** The storage of a device finds "First.so" under "first.so" too. */
    @Test public void otherCapitalsMakeNoSecondProject() throws Exception {
        final File file = save(project("first", "first.so", "ELF64", 10, 1), "first.so");
        assertTrue(file.renameTo(new File(files.folder, "First.so.mintproj")));
        final List<ProjectList.Entry> entries = entries();
        assertEquals(List.of("First.so"), names(entries));
        assertEquals("first", entries.get(0).id);
        assertEquals(ProjectFiles.State.SAVED, entries.get(0).state);
    }

    /** A colleague put a newer version in the place of the file. It is one project as long as nothing was changed here. */
    @Test public void aReplacedFileStaysWithItsProjectUntilItIsOpenedOnItsOwn() throws Exception {
        final File first = project("first", "first.so", "ELF64", 10, 1), file = save(first, "first.so");
        final File newer = project("newer", "newer", "ELF64", 10, 2);
        Files.write(new File(newer, "input.bin").toPath(), Files.readAllBytes(new File(first, "input.bin").toPath()));
        Files.write(new File(newer, "program.mint").toPath(), "edits of a colleague".getBytes(StandardCharsets.UTF_8));
        final File version = save(newer, "newer");
        assertTrue(version.renameTo(file));

        // The second project found its file under the name of the first.
        List<ProjectList.Entry> entries = entries();
        assertEquals(2, entries.size());
        assertEquals("newer", entries.get(0).id);
        assertEquals(file, entries.get(0).file);
        assertEquals("first", entries.get(1).id);
        assertNull(entries.get(1).file);

        // Without the second project it is the new version of the first one.
        saved.remove(1);
        for (File left : newer.listFiles()) assertTrue(left.delete());
        assertTrue(newer.delete());
        entries = entries();
        assertEquals(1, entries.size());
        assertEquals("first", entries.get(0).id);
        assertEquals(ProjectFiles.State.REPLACED, entries.get(0).state);
        assertEquals(file, entries.get(0).file);
        assertFalse(entries.get(0).isUnsaved());
    }

    @Test public void theOrderAndTheSearchAreThoseOfTheUser() throws Exception {
        project("a", "Їжак.so", "ELF64", 30, 1);
        project("b", "апка.exe", "PE32+", 10, 3);
        project("c", "яблуко.so", "ELF64", 20, 2);
        assertEquals(List.of("апка.exe", "яблуко.so", "Їжак.so"), arranged("", ProjectList.Order.RECENT));
        assertEquals(List.of("апка.exe", "Їжак.so", "яблуко.so"), arranged("", ProjectList.Order.NAME));
        assertEquals(List.of("Їжак.so", "яблуко.so", "апка.exe"), arranged("", ProjectList.Order.SIZE));
        assertEquals(List.of("Їжак.so"), arranged("їжак", ProjectList.Order.NAME));
        assertEquals(List.of("Їжак.so", "яблуко.so"), arranged(" elf  ARM64 ", ProjectList.Order.NAME));
        assertEquals(List.of(), arranged("elf windows", ProjectList.Order.NAME));
    }
}
