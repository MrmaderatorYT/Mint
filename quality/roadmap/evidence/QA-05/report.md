# QA-05 — Compiler matrix

State: blocked. All binaries come from Clang and LLD.

Done: `-O0`, `-O1`, `-O2`, `-O3`, `-Os`, `-Oz` and LTO for seven instruction sets, shared and executable, stripped and
with debug data. Clang also makes the Windows files.

Missing: a second family. GCC with GNU ld for Android/Linux and MSVC for Windows are not installed here.

To unblock: GCC cross compilers for AArch64 and x86-64, and a Windows machine with MSVC, or files that it built
from known sources.
