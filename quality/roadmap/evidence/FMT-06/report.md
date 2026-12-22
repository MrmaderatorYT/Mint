# FMT-06 — damaged optional metadata

Outcome: damage in debug, unwind, exception and identity tables costs only what those tables say. The memory map, the
entry point and the bodies of exported functions stay the same, and every loss is reported.

`optional_metadata` overwrites each optional table of 15 images (ELF for five targets with C and C++ exceptions, PE for
x64, ARM64 and x86, Mach-O for two) in seven ways: zeros, ones, random bytes, an impossible first length, a lost second
half, and two sets of flipped bits. Every copy is opened and analyzed like a user's file. More than 700 damaged copies
pass; about 400 lose something and say so. 60 copies with a broken container header are refused before a program exists.

Fixed on the way: an ARM64 exception length inside running code cut a function in two; an `.eh_frame` whose first
record was zeroed disappeared without a word.

The transactional side (nothing published after a refused import, the previous program restored) is covered by
`program_state` and `native_loaders`; coverage-guided runs for the same parsers are in `docs/production/fuzzing.md`.

Limits: a landing pad is known only from the exception tables, so it is lost with them. Damage inside base tables
(symbols, relocations, segments) is not part of this item. Reviewed only by the author.
