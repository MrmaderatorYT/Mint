# FMT-04 — Mach-O containers against the LLVM readers

Outcome: fixups, exports, stubs, function starts and unwind ranges agree with `llvm-objdump` and `llvm-dwarfdump`, and
each slice of a universal file gives exactly the facts of the thin image it was made from.

`container_matrix`: ARM64 and x86-64 in six linker modes (chained and classic fixups, macOS 10.13, bind at load,
executable, iOS), as linked and stripped, plus five universal files: 32 images, 3826 facts.

Fixed on the way:

- Stubs had no names at all, so calls to imported functions were anonymous. They are read like ELF stubs, and rules
  for C names (functions that never return, signature libraries) skip the leading underscore.
- A lazy pointer resolved to the binding helper instead of the import.
- `__eh_frame` was looked up under a name no Mach-O section has, and its backward distances were rejected.
- A bind or rebase stream that moves backwards was rejected as a whole.
- The target of a re-exported symbol is kept.

Slice identity is tested by `native_loaders`: a project made on the second slice of a universal file reopens on that
slice only, is refused for the first slice at the same address, and its patch export changes the selected bytes of the
complete file and nothing else. `ArchiveJniProbe` and `PlatformJniProbe` repeat this through an archive and the JNI.

Limits: images come from `ld64.lld`; Apple `ld`, `arm64e` authenticated pointers and 32-bit slices are covered only by
the hand-made images of `native_loaders`. When a universal file has both `arm64` and `arm64e`, the first supported one
is taken and named in the report. Reviewed only by the author.
