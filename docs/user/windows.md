# What each window shows

Mint can show a program in windows like those of Ghidra. This page explains
each of them: what it is, what it is for and how to read it. The app has the
same texts: touch the question mark in the title of a window, or press `F1`.

[Coming from Ghidra](from-ghidra.md) tells how to choose this look and compares
the names and the keys. [Українською](windows-uk.md).

Status of this page: `mixed`. The windows were rendered on a computer with the
real engine and sample files. The examples are illustrations: names, addresses
and numbers depend on your program.

<!-- Written by tools/mint_window_guide.py from the help of the app. Change the texts there. -->

## Contents

- [Short dictionary](#short-dictionary)
- [Symbol Tree: everything that has a name](#symbol-tree-everything-that-has-a-name)
- [Program Trees: the parts of the file](#program-trees-the-parts-of-the-file)
- [Listing: the machine instructions](#listing-the-machine-instructions)
- [Decompile: code like C](#decompile-code-like-c)
- [Function Graph: the ways through a function](#function-graph-the-ways-through-a-function)
- [Intermediate Code (IR): between instructions and C](#intermediate-code-ir-between-instructions-and-c)
- [Memory Writes: what a function changes](#memory-writes-what-a-function-changes)
- [Memory Map: what lies where](#memory-map-what-lies-where)
- [Function Call Trees: who calls whom](#function-call-trees-who-calls-whom)
- [Defined Strings: the texts in the program](#defined-strings-the-texts-in-the-program)
- [Data Type Manager: structures and their fields](#data-type-manager-structures-and-their-fields)
- [Bookmarks: places to come back to](#bookmarks-places-to-come-back-to)
- [Console: the messages of Mint](#console-the-messages-of-mint)

## Short dictionary

- Binary: a finished program made of machine instructions, without its source
  code. ELF files are for Android and Linux, PE files for Windows and Mach-O
  files for Apple systems.
- Address: the number of a byte in memory, written in hexadecimal, for example
  0x4234.
- Instruction: one command for the processor.
- Register: a storage place inside the processor, for example x0, w8 or rax.
- Stack: the memory where a function keeps its local variables. The register sp
  points to its top; on x86 it is rsp or esp.
- Pointer: a number that is the address of something else.
- Offset: the distance in bytes from a start, for example +0x8.
- Section: a part of the file, for example .text with the code or .data with
  variables.
- Symbol: a name that was kept in the file.
- Import: a function that the program takes from a library.
- Entry point: the place where the system starts to run the program.
- Signature, prototype: the result and the parameters of a function, for example
  int add(int a, int b).
- Basic block: instructions that always run one after another.
- Cross-reference, XREF: a note about the place that uses this address.
- Intermediate code, IR: the program written in simple steps, between the
  instructions and C.
- Patch: your change of the bytes of the program. It stays in the project and
  does not touch the file that you opened.

```text
00004234  00 78 1f 53  lsl w0, w0, #1

00004234     address
00 78 1f 53  bytes of the instruction
lsl          what it does: shifts the bits left
w0, w0, #1   the result, the number, by how many bits
```

This is how a row of Listing is made up. The other windows use the same words.

## Symbol Tree: everything that has a name

**What it is**

A list of everything in the program that has a name: functions, labels and the
libraries that it uses. Folders keep them apart.

**What it is for**

This is a good place to start. When the file has kept the names of its
functions, they tell what the program can do. When it has not, Mint names a
function after its address, for example sub_1080.

**What is in the folders**

- Imports: functions that the program takes from libraries. For example, socket
  means work with the network, and fopen means work with files.
- Exports: functions and data that the program offers to others.
- Functions: all functions of the program.
- Labels: the names of data and of places in the code.
- Namespaces: the same functions, sorted by their C++ or Java classes.

**What you can do**

Touch a folder to open it, or a function to go to it. The field at the bottom
searches all folders by name or address; with a keyboard, Enter goes on from it
to the first match, and Escape clears it. A long touch opens the menu.

The functions that you opened stay as buttons above the windows. Touch one to
return to it, or its cross to close it.

```text
▸ Imports
▸ Exports        2
▾ Functions      2
    add_numbers  00001000
    check_value  00001020
▸ Labels         5
```

A folder shows how many entries it has, and an entry shows its address.

## Program Trees: the parts of the file

**What it is**

The sections of the file. These are the parts that the compiler has divided it
into. Each has a name, an address and permissions.

**What it is for**

To get to the right part quickly, and to know what you are looking at: code,
texts or variables.

**How to read it**

- .text: the code of the program.
- .rodata, or .rdata in a Windows file: data that never change, such as texts
  and tables.
- .data: variables with a first value.
- .bss: variables that start as zero. The file has only their size.
- .plt and .got: the way to the functions of the libraries.

The letters are the permissions: r to read, w to change, x to run.

**What you can do**

Touch a section to go to its start. Memory Map shows the same sections with
their end and size.

```text
▾ program.elf
    .text      00001000  r-x
    .rodata    00002000  r--
    .data      00003000  rw-
    .bss       00003200  rw-
```

Each entry has the name of a section, its first address and its permissions.

## Listing: the machine instructions

**What it is**

The whole program row by row, in the order of its addresses: sections,
functions, machine instructions and data.

**What it is for**

To see what the processor really does. Decompile retells the code and can be
incomplete, while Listing shows the instructions themselves.

**How to read it**

A row has the address, the bytes of the instruction, its name and its operands,
which are registers, numbers or addresses. XREF next to a function tells from
where it is used.

**What you can do**

A touch selects a row, and the other windows show the same place. A double touch
follows the address in the row. A long touch opens the menu, where you can add a
comment, a label, a type or a patch. A button in the title of the window shows
or hides the bytes of the instructions.

```text
          example   XREF[1]: 00001040(c)
00001000  20 00 80 d2   mov x0, #1
00001004  c0 03 5f d6   ret
```

A row has an address, the bytes, the instruction and its operands. XREF counts
the references to a function and names the first ones: c is a call, j is a jump
and \* is a pointer in the data.

## Decompile: code like C

**What it is**

The current function as C-like code. Mint puts this code together from the
machine instructions; the file does not contain the original source code.

**What it is for**

Conditions, loops and calls are much faster to read here than hundreds of
instructions. This is usually the window in which you find out what a function
does.

**How to read it**

The first line says whether the result is complete, and a button above the code
explains why it is partial. The file has no names of variables, so Mint makes
them up: a_x0 is the parameter in register x0, and v8 is a variable. Labels and
goto remain where the structure of the code cannot be proven.

**What you can do**

Touch a line, and Listing marks its instructions. It works the other way round
as well. A double touch on a name or an address goes there. A long touch opens
the menu: rename a variable or a function, change a type or the signature,
create a structure, comment and copy. The more names you correct, the easier the
code is to read. With a keyboard, L renames the touched word and Ctrl+L changes
the type of a variable.

Whole program in the title of the window shows the prototypes of all functions.

```text
uint64_t example(void) {
    return 1;
}
```

The first line is an inferred signature, and the body is a result of the
analysis. It is neither the original source nor C that is sure to compile to the
same program.

## Function Graph: the ways through a function

**What it is**

The current function as a drawing. A box is a block: instructions that always
run one after another. An arrow shows which block can be next.

**What it is for**

Conditions and loops are visible at once: two arrows out of a block are a
condition, and an arrow back up is a loop. In a long function a branch is easier
to find here than in Listing.

**What you can do**

Touch an instruction to select it in all windows. Drag the graph to move it,
spread two fingers to enlarge it, and touch it twice to see all of it.

The button in the title of the window switches to the call graph of the program.
There a box is a whole function, an arrow is a call, and a touch opens a
function. When a call graph is too large, Mint draws a part of it and Console
says how much is left out.

```text
  [0x1000: compare]
      /       \
 [0x1010]  [0x1020]
      \       /
       [return]
```

A missing arrow after an indirect jump can mean that its target is not proven.

## Intermediate Code (IR): between instructions and C

**What it is**

IR means intermediate representation. Mint translates every machine instruction
into this code and builds the C code from it. The way is: Listing → Intermediate
Code → Decompile.

**What it is for**

Every processor has instructions of its own, and one of them often does several
things, for example subtracts and sets flags. In the intermediate code
everything is split into simple steps that are the same for ARM, x86 and the
others. Look here when the C code seems strange: you see what Mint has
understood from each instruction. For everyday work Listing and Decompile are
enough.

**How to read it**

Each line is one step: result = operation operands.

- x0, w0 and rax are registers, t0 and t1 are temporary values of Mint.
- The number after a colon is a size in bytes: 3:4 is the number 3 in four
  bytes.
- copy copies, load reads from memory, store writes to it.
- add and sub calculate. and, or and xor combine the bits of two numbers, shl
  and shru shift them.
- eq tells whether two numbers are equal, ne whether they differ, ltu and lts
  whether the first one is smaller. The result 1 means yes, 0 means no.
- zext fills a number up with zeros to a larger size, sext does the same and
  keeps the sign, trunc keeps only the low bytes.
- branch is a jump, cbranch is a jump on a condition, and call calls a function.
- ZF, SF, CF and OF (on ARM Z, N, C and V) are the flags of the processor: the
  result is zero, negative, has a carry, has an overflow. On x86 almost every
  operation sets them, so one instruction gives many lines.
- block is a part without jumps inside. The numbers after its arrow are the
  blocks that can come next.
- intrinsic is an instruction that Mint cannot split and keeps whole.

**What you can do**

Touch a line, and the other windows show the same instruction. Whole program in
the title of the window shows how much of the program Mint could translate.

Ghidra calls its own code of this kind P-Code.

```text
Listing:
  00004234  lsl w0, w0, #1
  00004238  add w0, w0, #3

Intermediate Code (IR):
  t0:4 = shl w0, 1:1
  x0 = zext t0:4
  t1:4 = add w0, 3:4
  x0 = zext t1:4

Decompile:
  return ((uint32_t)a_x0 << 1) + 0x3;
```

The same code in three windows: double a number and add 3. This is the function
scale_score of the lesson “Read your first function” in Learn, so you can open
it and compare the windows yourself.

## Memory Writes: what a function changes

**What it is**

The places in memory that the current function changes. They are grouped by the
pointer: what it writes through x0, what through x1 and what into its own stack.

**What it is for**

- You see what a function does besides its result: which memory it changes.
- You see the fields of a structure. Writes through one pointer at +0x0, +0x4
  and +0x8 are most likely a structure with three fields.
- You see which global variables it changes: these have an address of their own.

**How to read it**

A folder is a pointer or the stack, where a function keeps its local variables.
A row in it is an offset, which is the distance in bytes from the start of that
memory. Bytes is the size of the written value, and Writes is the number of
instructions that write there. A computed address is one that the function has
worked out itself.

**What you can do**

Touch a row with an address to go there. Whole program in the title of the
window lists the functions that write most. Edit → Auto Create Structure…
suggests a structure from these fields.

This is what the analysis has found. Where x0 really points is known only when
the program runs. Ghidra has no such window.

```text
Where                      Bytes  Writes
Through pointer x0            12       3
  +0x0                         4       1
  +0x4                         4       1
  +0x8                         4       1
Stack of the function (sp)    16       2
  -0x10                        8       1
  -0x8                         8       1
```

Through x0 the function fills three fields of 4 bytes, which looks like a
structure. It saves two values of 8 bytes in its stack.

## Memory Map: what lies where

**What it is**

A table of the program in memory: where each part starts and ends, how large it
is and what is allowed there.

**What it is for**

The address of a thing tells you at once whether it is code, text or a variable.
When the code has the number 0x3200, the map shows whether it can be an address
in the program or is just a number. The permissions help as well: a part with x
has code, and a part with w has variables.

**How to read it**

A block is a piece of memory that the system loads as a whole. Under it are the
sections of the file that are in it.

- Start and End: the first and the last address.
- Size: in bytes, as a hexadecimal number.
- Access: r to read, w to change, x to run.
- In file: no means that the file does not have these bytes and the system fills
  them with zeros.

A narrow window leaves out some columns. Make it wider to see all of them.

**What you can do**

Touch a row to go to its start. The part with the current address is marked.

```text
Name       Start     End       Access  In file
seg1       00001000  00001fff  r-x     yes
  .text    00001000  00001bff  r-x     yes
  .plt     00001c00  00001fff  r-x     yes
seg2       00003000  00003fff  rw-     partly
  .data    00003000  000031ff  rw-     yes
  .bss     00003200  00003fff  rw-     no
```

seg1 has the code: it can run (x) but not change. seg2 has the variables. The
file has no bytes for .bss, because these variables start as zero.

## Function Call Trees: who calls whom

**What it is**

Two lists for the current function: who calls it, and what it calls.

**What it is for**

To understand what a function is needed for. Go up to its callers to find where
an action starts, or down to see its steps. For example, from the function that
shows an error you get to the check that has failed.

**What you can do**

Touch the arrow of an entry to open the next level, or its name to go there. A
call whose target is known only at run time is only counted.

To see what refers to a single address, choose Search → Show References to
Address.

```text
▾ Incoming Calls
    main     00001040
▾ Outgoing Calls
    memcmp   00004910
```

A caller shows the address of its first call, and a called function shows its
own address.

## Defined Strings: the texts in the program

**What it is**

The texts that are in the file of the program: messages, file names, web
addresses, formats for output.

**What it is for**

It is the fastest way to the right place. Look here for a message that the
program shows, for example “Connection failed”, then for the function that uses
it, and you are at the code for the network.

**How to read it**

A text stands in quotation marks, as in C, and \n inside is the start of a new
line. A u in front of the marks says that every character takes two bytes.
Programs for Windows keep their texts like that.

**What you can do**

1. Type a part of the text into the field at the bottom to shorten the list.

2. Touch a text to see it in Listing.

3. Touch it long and choose Show References to Address to find the code that
uses it.

Turn off Whole program in the title of the window to see only the texts of the
current function. A text that is missing here can still exist, because a program
can decode it at run time.

```text
"Hello, world"      00002000
"invalid input\n"   00002020
u"Open file"        00002040
```

Each entry shows a text and the address where its bytes start.

## Data Type Manager: structures and their fields

**What it is**

The types that Mint knows: the built-in ones, for example u32 for a whole number
in 4 bytes and f64 for a decimal number in 8 bytes, and those of your program,
for example structures.

**What it is for**

A structure is several values that lie next to each other in memory. As long as
Mint does not know it, Decompile writes \*(uint32_t\*)(a_x0 + 0x4). After you
have described the structure and given its type to the parameter, the name of
the field stands there.

**What you can do**

Touch a type of the program to change it. More actions in the title of the
window has Add or replace definition, Remove definition, Import type / signature
library, View definitions, Exportable GNU C11 type header and View imported
signatures.

The easiest start is Edit → Auto Create Structure…: Mint suggests the fields
that the current function uses through a pointer.

```text
Packet=struct{length:u32;flags:u32}

struct Packet {
  uint32_t length;
  uint32_t flags;
};
```

The first line is how you type a structure in Mint, and the C declaration below
shows its layout.

## Bookmarks: places to come back to

**What it is**

Places that you have marked yourself, with your own words.

**What it is for**

So that a find does not get lost while you are busy with something else. Set a
bookmark and come back later. Bookmarks are stored in the project.

**What you can do**

Touch a row of Listing long and choose Bookmark…, or press Ctrl+D. Touch a
bookmark here to go to its place.

```text
Reads the header     00004234
Look at this loop    000047c8
```

Each entry has your words and the address of the place.

## Console: the messages of Mint

**What it is**

Messages about the opened file: what it is, how well Mint supports it, warnings
and errors.

**What it is for**

Look here when a file does not open, a graph is shortened or a result is
incomplete. The reason is written here.

**How to read it**

After a file has been opened you see:

- Facts about the file: its format, processor and entry point, the number of
  sections and symbols, the libraries it needs.
- Analysis: how many functions Mint has looked at and whether it used a saved
  result.
- What Mint can do with this file. Experimental means that the result needs more
  checking.

**What you can do**

While Mint opens a file or runs a script, Stop at the top ends the work.

```text
File format: ELF64
Processor: arm64
Analysis: full, functions looked at: 16, everything was read anew

What Mint can do with this file (ELF64, aarch64, little-endian):
  Listing                      yes
  Decompile                    yes
  External debugger            experimental
```

The first lines describe the file, and the table tells what Mint can do. The
messages depend on the file.
