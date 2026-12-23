# MEM-03 — Tail calls, library effects, pointer origins

Outcome: next to the strict analysis, which every proof still uses, Mint has a model that assumes the calling
convention. It knows where a pointer comes from, what library functions do and what a tail call leaves behind.
Design and assumptions: `docs/production/memory-effect-model.md`.

Up to 391 functions of four stripped programs, spread over the whole file (`corpus-2026-12-23.txt`):

| Program | Calls with a known effect | Loads with a known store |
| --- | --- | --- |
| googletest, AArch64 | 8 → 920 of 2561 | 45 → 694 of 5196 |
| googletest, x86-64 | 4 → 847 of 2448 | 54 → 637 of 5185 |
| Lua, AArch64 | 103 → 343 of 2202 | 91 → 1361 of 5640 |
| Lua, x86-64 | 54 → 356 of 2285 | 66 → 1175 of 6031 |

Nothing the strict analysis knows is missing from the model. Each fact that rests on an assumption is marked.

- **Tail calls.** A direct jump to another function is a call and a return on every supported mode, also through a
  PE import thunk. 32-bit x86 callees that remove their arguments (`ret n`) move the caller's stack pointer.
- **Library contracts.** A contract needs the library and the symbol version, never the name alone. The test
  builds the same call with the right identity and with wrong ones, for ELF, PE and Mach-O.
- **Pointer origins.** Arguments, own frame, allocations, `errno`, older memory and pointers read from memory
  are kept apart.

Tests (`tests-2026-12-23.log`):

- `memory_trace` runs compiled C of eight targets at four levels in the interpreter and compares every fact with
  what happened: 395380 checks, no difference.
- `memory_effect_oracle` does the same with random programs, some of which break the convention. The suite runs
  2400 programs; a single long run took 32000 programs with about 80000 functions, no difference.
- `memory_effect_rules`: 56399 checks. Each rule has a case it accepts and one it refuses.
- `library_contracts`, `compiler_idioms`, `callee_cleanup`.

Found on the way and fixed:

- A function that returns the result of its last call without naming the register returned an unknown value.
- Handlers of exceptions read wrong values; recorded in DBGDATA-05.

Limits: imports that remove their arguments (WinAPI on 32-bit x86) and jumps through an import slot stay
unresolved. Pointers are not followed through memory in general. Following calls costs time. After MEM-04 and TYPE-04
it was made cheaper again: the Lua samples need 5 and 7 % more instructions than the first baseline, the other
libraries 2 to 26 % fewer (`quality/baselines/host.json`). Reviewed only by the author.
