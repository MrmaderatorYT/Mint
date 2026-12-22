# TYPE-07 — Stable names and code mapping

Outcome: names survive edits elsewhere in the function, and a line of pseudo-C, an instruction, an IR operation and
a block lead to each other. Where only the block is known, Mint shows the range and says so.

- `pseudo_map` compiles one fixture at `-O0` and `-O2` and checks every mapped line against the instructions. In
  six functions that are then patched, names of untouched values stay.

| Instructions with a line of their own | `-O0` | `-O2` |
| --- | --- | --- |
| AArch64 | 863 of 1084 | 405 of 520 |
| x86-64 | 769 of 895 | 517 of 665 |
| ARM | 1077 of 1251 | 531 of 704 |
| i386 | 1006 of 1347 | 844 of 1214 |

The other instructions map to their block.

- `SourceMapTest` covers the parsing and choice of lines in Java.
- `CodeNavigationDeviceTest` on the tablet SM-T720 (Android 15, arm64): a statement opens its instructions, "Show in
  Pseudo-C" marks exactly that statement, "Show in IR" marks only the operations of the address. "Show in CFG" was
  checked by hand and selects the block.

Limits: a value that disappears from the text has no line. Reviewed only by the author.
