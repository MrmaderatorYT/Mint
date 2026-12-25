package com.ccs.mint.ui;

import static org.junit.Assert.*;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicBoolean;

/** The files in the folder that the user sees, and which of them belongs to which project. */
public final class ProjectFilesTest {
    private static final ProjectArchive.Facts FACTS = new ProjectArchive.Facts("libnative.so", "ELF64", "arm64", 1000);

    @Rule public final TemporaryFolder temporary = new TemporaryFolder();
    private ProjectFiles files;
    private File folder, projects, project;
    private long clock = 1_700_000_000_000L;

    @Before public void before() throws Exception {
        folder = new File(temporary.getRoot(), "Documents/Mint");
        projects = temporary.newFolder("projects");
        project = project("one", "edits");
        files = new ProjectFiles(folder);
    }

    private File project(String id, String edits) throws IOException {
        final File directory = new File(projects, id);
        assertTrue(directory.mkdir());
        Files.write(new File(directory, "input.bin").toPath(), ("binary of " + id).getBytes(StandardCharsets.UTF_8));
        edit(directory, edits);
        return directory;
    }

    /** A second project of the program. */
    private File twin(String edits) throws IOException {
        final File directory = project("twin", edits);
        Files.write(new File(directory, "input.bin").toPath(), Files.readAllBytes(new File(project, "input.bin").toPath()));
        return directory;
    }

    /** What the engine does with every edit: the file gets a new content and a new time. */
    private void edit(File directory, String edits) throws IOException { put(new File(directory, "program.mint"), edits); }

    private void put(File file, String content) throws IOException {
        Files.write(file.toPath(), content.getBytes(StandardCharsets.UTF_8));
        assertTrue(file.setLastModified(clock += 2000));
    }

    private File save(File directory, String name) throws IOException { return save(files, directory, name); }

    private File save(ProjectFiles files, File directory, String name) throws IOException {
        return files.save(directory, new ProjectArchive.Metadata(name, null, 1, 2, 3), FACTS.at(clock += 2000), new AtomicBoolean());
    }

    /** Debug information from a file of its own, the way the engine keeps it. */
    private void debug(File directory, String content) throws Exception {
        final String[] hashes = new String[2];
        final File loaded = temporary.newFile();
        put(loaded, content);
        hashes[0] = ProjectArchive.checksum(new File(directory, "input.bin"), null);
        hashes[1] = ProjectArchive.checksum(loaded, null);
        put(new File(directory, "program.mint.debug." + hashes[1] + ".bin"), content);
        put(new File(directory, "program.mint.debug"), "MINT_DEBUG 1\n" + hashes[0] + '\n' + hashes[1] + "\n0\n");
    }

    private File read(File file) throws Exception {
        return files.open(file, projects, new AtomicBoolean(), null, ProjectArchive.Adoption.NONE).binary.getParentFile();
    }

    /** The content of a project file as somebody else would write it. */
    private byte[] foreign(String edits) throws Exception { return foreign(edits, null); }

    private byte[] foreign(String edits, String debug) throws Exception {
        final File other = temporary.newFolder();
        Files.copy(new File(project, "input.bin").toPath(), new File(other, "input.bin").toPath());
        edit(other, edits);
        if (debug != null) debug(other, debug);
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        ProjectArchive.writeProject(out, other, new ProjectArchive.Metadata("foreign", null, 0, 0, 0), FACTS.at(clock += 2000), new AtomicBoolean());
        return out.toByteArray();
    }

    private void replace(File file, byte[] content) throws IOException {
        Files.write(file.toPath(), content);
        assertTrue(file.setLastModified(clock += 2000));
    }

    private void is(ProjectFiles.State state, File file) {
        assertEquals(new ProjectFiles.Place(state, file), files.find(project));
    }

    private static String edits(File file) throws Exception {
        try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(file)) {
            return new String(zip.getInputStream(zip.getEntry("program.mint")).readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test public void aNameBecomesTheNameOfItsFile() {
        assertEquals("libnative.so", ProjectFiles.fileName("libnative.so"));
        assertEquals("Прошивка ☘ v2", ProjectFiles.fileName("  Прошивка ☘ v2 "));
        assertEquals("a_b_c", ProjectFiles.fileName("a/b\\c"));
        assertEquals("a_b", ProjectFiles.fileName("a\nb"));
        assertEquals("hidden", ProjectFiles.fileName("..hidden"));
        assertEquals("sample", ProjectFiles.fileName("sample.MintProj"));
        assertEquals("dots", ProjectFiles.fileName("dots. . "));
        for (String empty : new String[]{"", " ", "...", ".mintproj"}) assertFalse(empty, ProjectFiles.fileName(empty).isEmpty());
        // Letters of two bytes, and one of four that has to stay whole.
        final String longest = ProjectFiles.fileName("ї".repeat(300));
        assertEquals("ї".repeat(100), longest);
        assertEquals("ї".repeat(99), ProjectFiles.fileName("ї".repeat(99) + "\uD83C\uDF40"));
        assertTrue((longest + " (9999).mintproj.part").getBytes(StandardCharsets.UTF_8).length < 255);
    }

    @Test public void aTakenNameGetsANumber() throws Exception {
        assertEquals("lib.so", files.freeName("lib.so"));
        assertTrue(folder.mkdirs());
        put(new File(folder, "lib.so.mintproj"), "anything");
        assertEquals("lib.so (2)", files.freeName("lib.so"));
        put(new File(folder, "lib.so (2).mintproj"), "anything");
        assertEquals("lib.so (3)", files.freeName("lib.so"));
        assertEquals("lib.so (3)", files.freeName("lib.so (2)"));
        assertFalse(files.isFree("lib.so"));
    }

    @Test public void theFileFollowsTheProject() throws Exception {
        is(ProjectFiles.State.NEW, null);
        final File file = save(project, "libnative.so");
        assertEquals(new File(folder, "libnative.so.mintproj"), file);
        is(ProjectFiles.State.SAVED, file);
        assertEquals("edits", edits(file));

        // Without a change nothing is written.
        final long time = clock += 2000;
        assertTrue(file.setLastModified(time));
        assertEquals(file, save(project, "libnative.so"));
        assertEquals(time, file.lastModified());

        edit(project, "more edits");
        is(ProjectFiles.State.BEHIND, file);
        assertEquals(file, save(project, "another name changes nothing"));
        assertEquals("more edits", edits(file));
        is(ProjectFiles.State.SAVED, file);

        // The analysis is part of the file too.
        put(new File(project, "program.mint.analysis"), "analysis");
        is(ProjectFiles.State.BEHIND, file);
        save(project, "libnative.so");
        assertTrue(files.files().get(0).header().analyzed());
        assertEquals("libnative.so", files.files().get(0).header().metadata().name);
        assertArrayEquals(new String[]{"libnative.so.mintproj"}, folder.list());
    }

    @Test public void aRenamedFileStaysTheFileOfItsProject() throws Exception {
        final File file = save(project, "first"), renamed = new File(folder, "second.mintproj");
        assertTrue(file.renameTo(renamed));
        is(ProjectFiles.State.SAVED, renamed);
        edit(project, "after the renaming");
        assertEquals(renamed, save(project, "first"));
        assertEquals("after the renaming", edits(renamed));
        assertFalse(file.exists());
    }

    @Test public void aRemovedFileComesBackWithTheNextSave() throws Exception {
        final File file = save(project, "first");
        assertTrue(file.delete());
        is(ProjectFiles.State.NONE, null);
        assertEquals(file, save(project, "first"));
        is(ProjectFiles.State.SAVED, file);
    }

    @Test public void aNewerVersionFromElsewhereIsNeverOverwritten() throws Exception {
        final File file = save(project, "shared");
        final byte[] newer = foreign("edits of a colleague");
        replace(file, newer);
        is(ProjectFiles.State.REPLACED, file);
        assertEquals(file, save(project, "shared"));
        assertArrayEquals(newer, Files.readAllBytes(file.toPath()));

        // Now both have edits, so both stay, each in a file.
        edit(project, "edits of mine");
        is(ProjectFiles.State.NONE, null);
        final File mine = save(project, "shared");
        assertEquals(new File(folder, "shared (2).mintproj"), mine);
        assertEquals("edits of mine", edits(mine));
        assertArrayEquals(newer, Files.readAllBytes(file.toPath()));
        is(ProjectFiles.State.SAVED, mine);
    }

    /** Somebody copied a backup over the file. */
    @Test public void anOlderVersionTakesNoLaterEditsAway() throws Exception {
        final File file = save(project, "shared");
        final byte[] backup = foreign("edits of last week");
        edit(project, "edits of today");
        assertEquals(file, save(project, "shared"));
        replace(file, backup);

        is(ProjectFiles.State.NONE, null);
        final File mine = save(project, "shared");
        assertEquals(new File(folder, "shared (2).mintproj"), mine);
        assertEquals("edits of today", edits(mine));
        assertArrayEquals(backup, Files.readAllBytes(file.toPath()));
    }

    /** Reading a file gives the project new files, but that is no new work. */
    @Test public void theNextVersionCountsAlsoWhenTheFileWasReadAfterIt() throws Exception {
        assertTrue(folder.mkdirs());
        final File file = new File(folder, "shared.mintproj");
        final byte[] first = foreign("first"), second = foreign("second"), third = foreign("third");
        replace(file, second);
        project = read(file);
        replace(file, third);
        is(ProjectFiles.State.REPLACED, file);
        replace(file, first);
        is(ProjectFiles.State.NONE, null);
    }

    /** Debug information that somebody loaded is a part of the work, though the edits do not tell it. */
    @Test public void addedDebugInformationIsAnotherVersion() throws Exception {
        final File file = save(project, "shared");
        final byte[] complete = foreign("edits", "debug information of a colleague");
        replace(file, complete);
        is(ProjectFiles.State.REPLACED, file);

        debug(project, "debug information of mine");
        assertFalse(ProjectFiles.isUnchanged(project));
        is(ProjectFiles.State.NONE, null);
        final File mine = save(project, "shared");
        assertEquals(new File(folder, "shared (2).mintproj"), mine);
        is(ProjectFiles.State.SAVED, mine);
        assertArrayEquals(complete, Files.readAllBytes(file.toPath()));
    }

    /** Another program can bring the next version at any time, also while Mint writes its own. */
    @Test public void aVersionThatArrivesDuringASaveStays() throws Exception {
        final File file = save(project, "shared");
        final byte[] later = foreign("edits of a colleague");
        final ProjectFiles interrupted = new ProjectFiles(folder) {
            @Override File part() {
                try { replace(file, later); }
                catch (IOException failure) { throw new AssertionError(failure); }
                return super.part();
            }
        };
        put(new File(project, "program.mint.analysis"), "only an analysis is new here");
        assertEquals(file, save(interrupted, project, "shared"));
        assertArrayEquals(later, Files.readAllBytes(file.toPath()));
        is(ProjectFiles.State.REPLACED, file);

        assertTrue(file.delete());
        assertEquals(file, save(project, "shared"));
        edit(project, "edits of mine");
        final File mine = save(interrupted, project, "shared");
        assertEquals(new File(folder, "shared (2).mintproj"), mine);
        assertEquals("edits of mine", edits(mine));
        assertArrayEquals(later, Files.readAllBytes(file.toPath()));
        assertEquals("nothing unfinished stays", 2, folder.list().length);
    }

    /** The link is written before the first file, because without it the file would be a second project. */
    @Test public void aFirstSaveThatEndedInTheMiddleIsMadeAgain() throws Exception {
        final ProjectFiles ending = new ProjectFiles(folder) {
            @Override File part() {
                return new File(super.part().getPath()) {
                    @Override public Path toPath() { throw new IllegalStateException("The process ended"); }
                };
            }
        };
        assertThrows(IllegalStateException.class, () -> save(ending, project, "first"));
        is(ProjectFiles.State.NONE, null);
        final File file = save(project, "first");
        assertEquals(new File(folder, "first.mintproj"), file);
        is(ProjectFiles.State.SAVED, file);
        assertArrayEquals(new String[]{"first.mintproj"}, folder.list());
    }

    /** Two workspaces can read a file at the same time. */
    @Test public void aFileThatWasReadTwiceBelongsToOneProject() throws Exception {
        final File file = save(project, "first");
        for (File left : project.listFiles()) assertTrue(left.delete());
        assertTrue(project.delete());
        project = read(file);
        final File second = read(file);
        is(ProjectFiles.State.SAVED, file);
        assertEquals(ProjectFiles.State.NEW, files.find(second).state());
        assertEquals(new File(folder, "first (2).mintproj"), save(second, "first"));
    }

    @Test public void theLastSaveIsKnownWhenTheProcessEndedBeforeTheLink() throws Exception {
        final File file = save(project, "libnative.so");
        final byte[] link = Files.readAllBytes(new File(project, "project.link").toPath());
        edit(project, "more edits");
        save(project, "libnative.so");
        Files.write(new File(project, "project.link").toPath(), link);

        is(ProjectFiles.State.BEHIND, file);
        assertEquals(file, save(project, "libnative.so"));
        is(ProjectFiles.State.SAVED, file);
        assertEquals("more edits", edits(file));
        assertArrayEquals("no second file", new String[]{"libnative.so.mintproj"}, folder.list());
    }

    @Test public void anotherProgramInThePlaceOfTheFileIsAnotherProject() throws Exception {
        final File file = save(project, "libnative.so"), other = project("two", "other edits");
        final byte[] content = Files.readAllBytes(save(other, "other").toPath());
        replace(file, content);

        is(ProjectFiles.State.NONE, null);
        final File next = save(project, "libnative.so");
        assertEquals(new File(folder, "libnative.so (2).mintproj"), next);
        assertEquals("edits", edits(next));
        assertArrayEquals("nobody touched the file of the other program", content, Files.readAllBytes(file.toPath()));
    }

    /** Somebody removed the file, and a second project of the same program got one with that name. */
    @Test public void theFileOfASecondProjectIsNotTaken() throws Exception {
        for (String edits : new String[]{"edits", "edits of the second"}) {
            final File file = save(project, "libnative.so"), second = twin(edits);
            assertTrue(file.delete());
            assertEquals(file, save(second, "libnative.so"));

            is(ProjectFiles.State.NONE, null);
            final File next = save(project, "libnative.so");
            assertEquals(new File(folder, "libnative.so (2).mintproj"), next);
            assertEquals("edits", edits(next));
            assertEquals(edits, edits(file));
            assertEquals(new ProjectFiles.Place(ProjectFiles.State.SAVED, file), files.find(second));

            assertTrue(next.delete());
            assertTrue(file.delete());
            for (File left : second.listFiles()) assertTrue(left.delete());
            assertTrue(second.delete());
        }
    }

    @Test public void aRenamedFileIsFoundWhenASecondProjectHasItsNameNow() throws Exception {
        final File file = save(project, "libnative.so"), renamed = new File(folder, "by hand.mintproj");
        assertTrue(file.renameTo(renamed));
        assertEquals(file, save(twin("edits of the second"), "libnative.so"));
        is(ProjectFiles.State.SAVED, renamed);
    }

    /** Copies keep their time in many file managers, so they look like the file itself. */
    @Test public void twoEqualFilesBelongToTwoProjects() throws Exception {
        final File file = save(project, "one"), copy = files.copy(file), second = twin("edits");
        assertTrue(copy.setLastModified(file.lastModified()));
        Files.copy(new File(project, "project.link").toPath(), new File(second, "project.link").toPath());
        assertTrue(file.renameTo(new File(folder, "first.mintproj")));

        final File first = files.find(project).file(), other = files.find(second).file();
        assertNotNull(first);
        assertNotNull(other);
        assertNotEquals(first, other);
        assertTrue(first.delete());
        is(ProjectFiles.State.NONE, null);
    }

    @Test public void aFileThatIsNoProjectAnyMoreStaysAsItIs() throws Exception {
        final File file = save(project, "shared");
        put(file, "a shopping list");
        is(ProjectFiles.State.NONE, null);
        assertEquals(new File(folder, "shared (2).mintproj"), save(project, "shared"));
        assertEquals("a shopping list", new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
    }

    /** A backup program can write the same content again with another time. */
    @Test public void theSameContentWithAnotherTimeIsTheSameFile() throws Exception {
        final File file = save(project, "shared");
        assertTrue(file.setLastModified(clock += 60_000));
        is(ProjectFiles.State.SAVED, file);
    }

    @Test public void aFileOfTheFolderBecomesAProjectThatStaysConnected() throws Exception {
        assertTrue(folder.mkdirs());
        final File file = new File(folder, "from a colleague.mintproj");
        replace(file, foreign("edits of a colleague"));
        final ProjectArchive.Restored restored = files.open(file, projects, new AtomicBoolean(), null, ProjectArchive.Adoption.NONE);
        project = restored.binary.getParentFile();
        is(ProjectFiles.State.SAVED, file);
        assertEquals("libnative.so", restored.facts.input());
        assertTrue(ProjectFiles.isUnchanged(project));
        assertEquals(files.files().get(0).header().binary(), ProjectFiles.binary(project));
        edit(project, "and mine");
        assertFalse(ProjectFiles.isUnchanged(project));
        assertEquals(file, save(project, "foreign"));
        assertTrue(ProjectFiles.isUnchanged(project));
        assertEquals("and mine", edits(file));
        assertArrayEquals(new String[]{file.getName()}, folder.list());
    }

    @Test public void theFolderListsProjectsAndForgetsUnfinishedFiles() throws Exception {
        assertTrue(files.files().isEmpty());
        final File file = save(project, "good");
        put(new File(folder, "damaged.mintproj"), "no project");
        put(new File(folder, "notes.txt"), "notes");
        put(new File(folder, "mint-0.mintproj.part"), "left by a process that ended");
        put(new File(folder, "sent.mintproj.part"), "a browser still loads it");
        assertTrue(new File(folder, "folder.mintproj").mkdir());
        final ProjectFiles.Found[] found = files.files().toArray(new ProjectFiles.Found[0]);
        Arrays.sort(found, java.util.Comparator.comparing(one -> one.file().getName()));
        assertEquals(2, found.length);
        assertEquals("damaged.mintproj", found[0].file().getName());
        assertNull(found[0].header());
        assertEquals(file, found[1].file());
        assertEquals(FACTS.input(), found[1].header().facts().input());
        assertFalse(new File(folder, "mint-0.mintproj.part").exists());
        assertTrue(new File(folder, "sent.mintproj.part").exists());
        assertTrue(new File(folder, "notes.txt").exists());
    }

    @Test public void aCancelledOrFailedSaveLeavesTheEarlierFile() throws Exception {
        final File file = save(project, "good");
        edit(project, "lost in the middle");
        assertThrows(IOException.class, () -> files.save(project, new ProjectArchive.Metadata("good", null, 0, 0, 0), FACTS, new AtomicBoolean(true)));
        assertEquals("edits", edits(file));
        assertArrayEquals(new String[]{file.getName()}, folder.list());
        is(ProjectFiles.State.BEHIND, file);
    }

    @Test public void renamingGoesOnlyToAFreeName() throws Exception {
        final File file = save(project, "first"), other = save(project("two", "other"), "second");
        assertThrows(ProjectFiles.NameTaken.class, () -> files.rename(file, project, "second"));
        assertEquals("other", edits(other));
        final File renamed = files.rename(file, project, "third/part");
        assertEquals("third_part.mintproj", renamed.getName());
        is(ProjectFiles.State.SAVED, renamed);
        assertEquals(renamed, files.rename(renamed, project, "third_part"));
        final File capital = files.rename(renamed, project, "Third_part");
        assertEquals("Third_part.mintproj", capital.getName());
        is(ProjectFiles.State.SAVED, capital);
        final String[] names = folder.list();
        Arrays.sort(names);
        assertArrayEquals(new String[]{"Third_part.mintproj", "second.mintproj"}, names);
        // A file that no project belongs to yet can get a name as well.
        assertEquals("fourth.mintproj", files.rename(other, null, "fourth").getName());
    }

    @Test public void aCopyIsAFileOfItsOwn() throws Exception {
        final File file = save(project, "first"), copy = files.copy(file);
        assertEquals("first (2).mintproj", copy.getName());
        assertArrayEquals(Files.readAllBytes(file.toPath()), Files.readAllBytes(copy.toPath()));
        is(ProjectFiles.State.SAVED, file);
    }

    @Test public void aDamagedLinkLeadsNowhere() throws Exception {
        final File file = save(project, "first");
        final Path link = project.toPath().resolve("project.link");
        final String[] lines = new String(Files.readAllBytes(link), StandardCharsets.US_ASCII).split("\n");
        for (String elsewhere : new String[]{"../first.mintproj", "/first.mintproj", "first.txt", ""}) {
            lines[1] = Base64.getEncoder().encodeToString(elsewhere.getBytes(StandardCharsets.UTF_8));
            Files.write(link, String.join("\n", lines).getBytes(StandardCharsets.US_ASCII));
            is(ProjectFiles.State.NEW, null);
        }
        Files.write(link, new byte[10_000]);
        is(ProjectFiles.State.NEW, null);
        assertTrue(file.exists());
    }

    /** The engine replaces its files by a rename, also while Mint reads them for the project file. */
    @Test public void anEditDuringTheSaveWaitsForTheNextOne() throws Exception {
        final boolean[] edited = {false};
        final ByteArrayOutputStream content = new ByteArrayOutputStream();
        ProjectArchive.writeProject(new OutputStream() {
            @Override public void write(int value) throws IOException { write(new byte[]{(byte) value}, 0, 1); }

            @Override public void write(byte[] data, int offset, int length) throws IOException {
                if (!edited[0]) {
                    edited[0] = true;
                    final File next = new File(project, "program.mint.next");
                    Files.write(next.toPath(), "too late".getBytes(StandardCharsets.UTF_8));
                    Files.move(next.toPath(), new File(project, "program.mint").toPath(), java.nio.file.StandardCopyOption.ATOMIC_MOVE);
                }
                content.write(data, offset, length);
            }
        }, project, new ProjectArchive.Metadata("busy", null, 0, 0, 0), FACTS, new AtomicBoolean());
        assertTrue(edited[0]);
        final File file = temporary.newFile("busy.mintproj");
        Files.write(file.toPath(), content.toByteArray());
        assertEquals("edits", edits(file));
    }
}
