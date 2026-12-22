# FMT-02 — ELF containers against the LLVM readers

Outcome: symbols, relocations, the pointers behind them, PLT stubs, initializers and unwind roots of linked ELF
images are the same as in `llvm-readobj`, `llvm-objdump` and `llvm-dwarfdump`, with nothing missing and nothing added.

`container_matrix` builds one program for AArch64, x86-64, ARM, x86-32 and RISC-V 64 in 11 linker modes: shared, PIE,
fixed address, BTI/PAC stubs, `-z now`, RELR, Android packed, both, garbage collection with folding, GNU hash without a
separate read-only segment, LTO. Each image is read as linked, stripped, and without its section table: 153 images,
15885 facts. The program has thread-local data, protected and weak symbols, copy relocations, packed and scattered
pointer tables.

Fixed on the way:

- Without sections, the symbol table length was guessed from the distance to the string table and gave two
  invented symbols. It now comes from the hash tables, for 32- and 64-bit alike.
- Without sections there were no PLT names. A stub is now recognized by its instructions and the slot it uses.
- Without sections there were no unwind roots. `PT_GNU_EH_FRAME` is used.
- A copy relocation reported the slot's own address as a pointer.

The difference between the relocation list and an applied value is written down in
`docs/production/container-facts.md` and checked for every relocated slot. TLS, GOT and import slots have no value.

Limits: only LLD output was compared; GNU ld and gold are not available on this machine (QA-05). Android ARM
unwind tables give landing pads but no function roots. Reviewed only by the author.
