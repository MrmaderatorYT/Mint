# Coming from Ghidra

Mint can show an open program in windows like those of Ghidra's CodeBrowser.
The windows, menus, actions and keys have the same names and places wherever
Mint has the same function. The menus offer nothing that Mint cannot do.

This look is a choice. The default is **Mint tabs**, which shows one view at a
time; the other pages of this tree name both.

Mint is an independent program. The authors of Ghidra did not make, review or
endorse it.

Status of this page: `mixed`. The table of keys is `verified here`: a unit test
compares it with the actions of the app. Device tests on a tablet with Android
15 cover selecting, following, the menus, the keys and the way back. The keys
came from the tests, not from a connected keyboard, and the layout of a phone
was only rendered on a computer. The names and keys of Ghidra come from the
files of its `stable` branch as of 2026-12-24.

## Choose the look

- On the start screen: **Look**, then **Ghidra-style windows**. On a phone it is
  in the menu in the upper right corner.
- In an open program: **Workspace tools → Project & files → Workspace look**.
- Back to the tabs: **Edit → Workspace Look…**, then **Mint tabs**.

Mint remembers the choice for every program. The program stays open at the same
address and nothing in the project changes; only the list of visited places
starts anew.

A tablet shows the windows side by side with the menus on top. A phone shows one
window at a time: the tabs at the bottom switch between them, and the button in
the upper right corner opens the same menus.

## Windows

| In Ghidra | In the Ghidra-style windows | In the tabs |
| --- | --- | --- |
| Program Trees | **Program Trees** | **Memory blocks** in Workspace tools |
| Symbol Tree | **Symbol Tree** with Imports, Exports, Functions, Labels and Namespaces | **Functions** |
| Data Type Manager | **Data Type Manager** | **Data Type Manager** in Workspace tools |
| Listing | **Listing** | **Disasm** |
| Decompile | **Decompile** | **Pseudo-C** |
| Function Graph | **Function Graph** | **CFG** |
| Function Call Graph | **Graph → Calls**, drawn in Function Graph | **CFG** without a selected function |
| Function Call Trees | **Function Call Trees** | **Xrefs** |
| Defined Strings | **Defined Strings** | **Strings** |
| Bookmarks | **Bookmarks** | none; the listing marks them |
| Console | **Console** | **Log** |
| Memory Map | **Memory Map** with the sections in each block | **Memory blocks** in Workspace tools |
| Script Manager | **Script Manager**, a dialog for Lua scripts | **Lua script editor** in Workspace tools |
| P-Code | **Intermediate Code (IR)**, the representation of Mint | **IR** |
| none | **Memory Writes** | **Writes** |

[What each window shows](windows.md) explains them one by one: what each is for
and how to read it. The app has the same texts. Touch the question mark in the
title of a window, or press `F1`.

The menu **Window** opens a window that you closed, and **Reset Window Layout**
returns all of them to their first places. Memory Map opens there too. Its table
has the first and the last address, the size and the rights of every block and
section, and a touch goes to the place.

With the Ukrainian language the windows have Ukrainian names, for example
**Лістинг** for Listing and **Проміжний код (IR)** for Intermediate Code. The
help topic **Перехід із Ghidra** lists them next to the names of Ghidra.

## Selecting, following and menus

All windows show the same place. When you select a row in Listing, Decompile
marks its statement, and the other way round.

| In Ghidra | With a finger | With a keyboard |
| --- | --- | --- |
| Click: select a place | Touch | Arrow keys, in the window in use |
| Double click: follow a name or an address | Double touch | Enter |
| Right click: the menu of the place | Long touch | `Shift+F10` or the menu key |
| Drag the line between two windows | Drag it | |

A mouse works as in Ghidra. Previous and next location show a place as you left
it: the same window, the same lines on the screen and the same word.

The title of the window in use has a colour. The arrow keys stay in that window,
and `Tab` goes on to the next button or window. In a tree, `Right` opens a
folder and `Left` closes it. From the filter below a tree, `Enter` or `Down`
goes on to the first match, and `Escape` clears the filter.

## Keys

These are the default keys of Ghidra. They need a connected keyboard, and then
the menus show them as well. With a Ukrainian layout the same keys work: `G` is
the key П, `;` is Ж and `Shift+[` is Shift and Х.

| Action | Menu | Key |
| --- | --- | --- |
| Import File… | File | `I` |
| Save Project | File | `Ctrl+S` |
| Export Program… | File | `O` |
| Undo | Edit | `Ctrl+Z` |
| Redo | Edit | `Ctrl+Shift+Z` |
| Edit Label… | Edit | `L` |
| Set Comment… | Edit | `;` |
| Bookmark… | Edit | `Ctrl+D` |
| Create Function | Edit | `F` |
| Choose Data Type… | Edit | `T` |
| Patch Instruction… | Edit | `Ctrl+Shift+G` |
| Rename Variable… | Edit | `L` in Decompile |
| Retype Variable… | Edit | `Ctrl+L` in Decompile |
| Auto Create Structure… | Edit | `Shift+[` |
| Auto Analyze | Analysis | `A` |
| Go To… | Navigation | `G` |
| Previous Location in History | Navigation | `Alt+Left` |
| Next Location in History | Navigation | `Alt+Right` |
| Go To Previous Function | Navigation | `Ctrl+Up` |
| Go To Next Function | Navigation | `Ctrl+Down` |
| Search Program Text… | Search | `Ctrl+Shift+E` |
| Search Memory… | Search | `S` |
| Bookmarks | Window | `Ctrl+B` |
| Decompile | Window | `Ctrl+E` |
| About This Window | Help | `F1` |

**Help → Keyboard Shortcuts** shows the same list in the app. **Search → Show
References to Address** has no key, because Ghidra sets none either.

Ghidra keeps many of these actions only in the menu of a place. In Mint they are
in that menu and in **Edit**.

## The first minutes

A built-in lesson has a small program to try this on. Choose **Learn** on the
start screen, open **Trace a loop** and close its guide with **Cancel**.

1. Touch the line with `if` in Decompile. Listing selects the instruction that
   it came from, `b.ne 0x4238`.
2. Double-touch this row in Listing. The selection follows the branch to its
   target. **Previous Location in History**, or Back on the device, returns to
   the row that you left.
3. Touch `v8_x0` in Decompile and press `L`. Without a keyboard, touch it long
   and choose **Rename Variable…**. Enter `total`: the new name appears
   everywhere in the function.
4. `Ctrl+Z` or **Edit → Undo** takes it back.
5. Press `G` or choose **Navigation → Go To…**, and enter `repeat_add` or an
   address. All windows go there.

## What works differently

- Mint stores every change at once, so nothing waits for a Save. **Save Project**
  writes the file of the project in `Documents/Mint`, and Mint does that by
  itself after the analysis and when you leave the program. Undo and Redo go
  through the changes since the program was opened.
- A project is one program with one file, `<name>.mintproj`, not a folder with
  many programs. The start screen lists the projects, and **Share Project…**
  gives the file to another app. See [Projects and their files](projects.md).
- Mint analyzes a program as soon as you open it. **Auto Analyze** looks for code
  again and has no options.
- **Create Function** removes a function that you created, after a question.
- **Edit Function Signature…** and **Choose Data Type…** take text, for example
  `uint64_t(int32_t count, void* buffer)`, `Packet*`, `u8[16]` or `cstring`.
- The name and the type of a parameter belong to the signature, so **Rename
  Variable…** on a parameter opens **Edit Function Signature…**.
- **Patch Instruction…** and **Patch Bytes…** change the project only.
  **Export Program…** writes a new file with the patches. See
  [Patch limitations](patch-limitations.md).
- **Archive Current Project…** writes a copy without the analysis to a place
  that you choose. See [Backup and recovery](backup-and-recovery.md).
- The first line of Decompile says whether the result is complete, and a button
  above the code explains why it is partial. See
  [Unknown and fallback behaviour](unknown-and-fallback.md).

## What Mint does not have

- the menu Select, Disassemble and Clear Code Bytes, and the keys that cycle
  through data types;
- the windows Bytes, Entropy, Overview, Data Type Preview, Disassembled View,
  Symbol Table, Register Manager, Equates Table, Relocation Table, Function Tags
  and Checksum Generator, and copies of a window;
- Ghidra projects, extensions and scripts. The scripts of Mint are written in
  Lua, see [Headless and SDK contracts](headless-and-sdk.md).
