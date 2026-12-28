Mint 0.10 Preview adds projects that you can carry from device to device, optional windows like those of Ghidra, and Pseudo-C that shows much more of a program.

## Projects
- Mint starts with a list of your projects. **New project** makes one for a program, and **Open file** opens a program or a project file.
- Every project has one file, `Documents/Mint/<name>.mintproj`, with the program, your edits and the finished analysis. It opens without a new analysis, also on another device with the same version of Mint.
- Projects from 0.9 get such a file when the list is shown for the first time, and keep your names, comments and local variables. Mint 0.9 cannot open the new files. **Back up complete project** still writes a file that it can read.
- A project is open in one window at a time, so two windows no longer undo each other's edits.

## Ghidra-style windows
- A second look of the workspace for people who know Ghidra: Listing and Decompile side by side with one selection, Symbol Tree, Memory Map, and the menus and default keys of the CodeBrowser. The tabs stay the default, and **Workspace look** switches between the two.
- Every window explains what it shows and how to read it, in English and Ukrainian.

Mint is an independent program. The authors of Ghidra did not make, review or endorse it.

## Pseudo-C
- Calls show their arguments and functions show their results, also without a declaration: arguments on the stack, floating-point numbers, vectors, 64-bit values on 32-bit processors, and what the format of `printf` names. When a call or a function can have more than is shown, the text says so.
- Loops, early returns, `&&` and `||`, `break`, `continue` and `switch` are written as C statements. In the measured sample the number of `goto` fell from 1,173 to 133.
- Code that used to end at an unknown jump goes on: virtual methods and callbacks as the last step of a function, interpreter loops with a computed `goto`, jump tables on all native architectures, and chains of computed jumps in obfuscated programs.
- 32-bit x86 has the x87 floating-point unit and shows arguments as values. x86 string instructions, BMI and more vector instructions are code now.
- Strings appear as strings, also those with 16-bit characters and those with letters outside of English.
- Tests compare the recovered C with its source, for AArch64 and x86-64 at five optimization levels.

## Analysis
- Programs without symbols show more functions, for example ARM libraries, whose unwind table Mint reads.
- Calls of imported functions have their names in ELF, PE and Mach-O files.
- DEX files have one row for each instruction, with the called method and the text of a string.

The [change log](https://github.com/MrmaderatorYT/Mint/blob/0.10-preview/docs/user/changelog.md) has the whole list. This is a preview, and the [known issues](https://github.com/MrmaderatorYT/Mint/blob/0.10-preview/docs/user/known-issues.md) say what is still wrong.

The APK supports Android 8.0 and newer on ARM64 and x86-64. Use the accompanying SHA-256 file to verify the download.
