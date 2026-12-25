# Projects and their files

Mint starts with the list of your projects. A project is one program together
with everything that is known about it, and it has one file:
`Documents/Mint/<name>.mintproj`. Copy that file or give it to somebody, and the
project goes with it, the finished analysis included.

Status of this page: `mixed`. The rules about the files are `verified here` by
unit tests, and the windows by a run of the real screens on a computer. What
Android does with the folder is described for Android 11 and newer; older
versions are `documented, unverified here`.

## The start screen

| Button | What it does |
| --- | --- |
| **New project** | Asks for a program and then for the name of the project. It always makes a new project, also when the program has one already. |
| **Open file** | Opens a program or a project file from any place. A program that has a project goes on with the one you changed last. A project file of the folder opens its project, and any other project file becomes a new one. |
| **Share**, next to a project | Gives the project file to another app. |
| **⋮**, or a long touch on a project | Open, share, rename, make a copy, delete. |

The list has a search for the name, the format and the processor, and three
orders: last opened, name and size. The line below a name says what the program
is, how large it is and when you opened it last. The mark next to it says:

| Mark | Meaning |
| --- | --- |
| analysis saved | The project opens without a new analysis. |
| not opened yet | The file is in the folder, but this copy of Mint has not opened it. |
| open now | A workspace has the project open. |
| new version of the file | Somebody replaced the file. Opening takes the new version. |
| no file yet | The project is only inside Mint. **Share** or the next time you leave the program gives it a file. |
| cannot be read | The file is damaged, or a newer version of Mint made it. |

### New project

The name becomes the name of the file. Mint proposes the name of the program and
adds a number when the name is taken.

**File type** normally stays at **Find out automatically**. **Raw code without a
format** is for firmware and memory dumps: it needs the processor, the address of
the first byte and the address where the code starts. **One part of a Mach-O
file** chooses the processor in a file for several of them.

If the program already has a project, the dialog says so and offers to open that
one.

## What the file holds

- the original program, so the file is enough to go on working on another
  device;
- the saved analysis;
- all your edits: names, comments, bookmarks, types, prototypes, local variables
  and patches;
- the place where you stopped, and the settings of raw code;
- external debug information, if you loaded some.

**The file holds the original program and your notes.** Give it only to people
who may see both. Mint does not encrypt it.

Undo history, plugins and the examples from **Learn** are not in it. An example
has no file at all.

## When Mint writes it

Mint keeps a working copy of every project in its own private storage and stores
each edit there at once. The file in `Documents/Mint` is written as a whole:

- after the analysis of a program that was opened;
- when you leave the program or switch to another app;
- when you choose **File → Save Project** (`Ctrl+S`) in the Ghidra-style windows,
  or share the project.

If nothing changed, nothing is written. A new version replaces the old one only
when it is complete, so a full storage or a lost process leaves the earlier file.

The projects of Mint 0.9 get their files when the list is shown for the first
time.

## When the file and Mint differ

Mint never overwrites a version that it did not write itself.

| What happened | What Mint does |
| --- | --- |
| You renamed the file | It stays the file of its project. The project has the new name. |
| You deleted the file | The project stays in the list and gets a file again the next time it is saved. To delete a project use **Delete…** in the list. |
| Somebody replaced the file with a later version, and you changed nothing since the last save | Opening takes the version from the file. |
| Somebody replaced the file with an older version, or you have new edits too | Both stay, and the list shows both. Yours gets a new file with a number the next time it is saved. |
| The file with this name belongs to another project now | Both stay. Yours gets a new file with a number the next time it is saved. |
| You opened a copy of the file, for example one with another name | It is another project from then on. |

A project is open in one window at a time. When you open it again, for example
from a file manager or in the split screen, the new window takes it over with all
edits and the earlier one closes.

## Another device or another person

1. Touch **Share** next to the project, or copy the file from `Documents/Mint`.
2. On the other device choose **Open file** and pick it.

Mint checks sizes, checksums and the edits before it takes a file, and refuses a
damaged one. The checksums find accidents, not a forgery, so open project files
only from people you trust, as you would do with any other document.

The analysis in the file is used only by the same version of Mint. Another
version analyses the program again and keeps all edits.

Mint 0.9 cannot open these files. For 0.9 use **Archive Current Project…** (in
the tabs **Back up complete project**); see
[Backup and recovery](backup-and-recovery.md).

## What Android allows

- **Android 11 and newer:** Mint needs no permission. Android shows Mint only the
  files that Mint wrote itself. A file that you copied into the folder with
  another app is not in the list, and neither are the files from before Mint was
  installed again. The last line of the list opens the folder in the picker of
  Android, where you can choose such a file.
- **Android 8 to 10:** the folder needs the permission for files. Without it the
  projects are kept only inside Mint, and the list says so.

The files stay when Mint is uninstalled. The working copies do not.

## Limits

- 512 MiB for the program, 16 MiB for the edits, 128 MiB for the analysis and 128
  MiB for external debug information. An analysis that is larger is left out, and
  Mint analyses the program again.
- A project is written as a whole, so saving a large one takes some seconds. It
  does not stop your work, but it needs free space for a second copy of the file.
- Mint does not merge two versions of a project.
