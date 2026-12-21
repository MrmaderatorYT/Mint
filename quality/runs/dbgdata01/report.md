# DBGDATA-01 — external debug object identity

Revision: the development tree at the time of the run (no commit made by the worker).
Host: macOS arm64, CMake host harness with ASan/UBSan (`MINT_HOST_SANITIZE=ON`), NDK 28.2 corpus.

## Change

`readDwarf(image, externalDebug, ...)` and `readPdb(image, pdb, ...)` now evaluate **every** available
identity instead of the first that answers, and record the decision as
`DwarfReport::identities` + `DwarfReport::identityVerified`:

| Evidence | Evaluated | Mismatch message class |
| --- | --- | --- |
| GNU debuglink CRC | always when `.gnu_debuglink` exists (non-split) | `identity mismatch: GNU debuglink CRC of '<name>' does not match (expected …, file is …)` |
| ELF build-ID | when either side has `.note.gnu.build-id` | `identity mismatch: build-ID <a> in the image, <b> in the debug object` |
| split-unit ID | when the selected object is a dwo | `split DWARF unit identity mismatch: skeleton unit ID … and split unit ID … differ` |
| PE RSDS GUID/age | whenever the PE records RSDS | `PDB identity mismatch: RSDS GUID matches but age differs (…)` / `RSDS age matches but GUID differs (…)` |

`allowUnverified` now covers exactly one case: no evidence on either side (`identity is unproven`,
report `unverified` + `partial`). Evidence on one side only is a mismatch even with the
acknowledgement. A matching debuglink does not excuse a disagreeing build-ID and a matching GUID does
not excuse a different age. A split unit legitimately lacks the build-ID note, so there the build-ID
is recorded but only enforced when both sides carry one and the skeleton/split-unit ID decides.
`dwarfReportText()` renders `Identity: verified|unverified` plus one line per evidence item.

Boundaries and the decision table: `docs/production/debug-identity.md`. Support-matrix limit text and
suite lists were updated for `dwarf_import`, `dwarf_import_be`, `pdb_import`, `debug_raw` and
`elf64_verified_dwarf`.

## Files

- `app/src/main/cpp/mint/debug/dwarf_reader.{h,cpp}`
- `app/src/main/cpp/mint/debug/pdb_reader.{h,cpp}`
- `app/hosttest/debug_identity_main.cpp` (new), `app/hosttest/external_debug_main.cpp`,
  `app/hosttest/pdb_main.cpp`, one `mint_tool`/`add_test` pair in `app/hosttest/CMakeLists.txt`
- `docs/production/debug-identity.md` (new), `docs/production/support-matrix.json`

## Tests

`debug_identity_contract` builds all fixtures from bytes: ELF containers with a debuglink, a build-ID
note and a split skeleton/dwo pair, plus an MSF7 PDB with a PE carrying an RSDS record. 99 semantic
checks: one accept case per evidence kind (asserting the recorded state, `identityVerified` and the
rendered provenance), a mismatch case that also runs with `allowUnverified=true` and asserts the
report is untouched, and for every kind the one-sided case in both directions. PDB separates GUID from
age and also checks the DBI age; a PE without any RSDS record is the only acknowledgement case
(`unavailable`, `partial`). A truncated PDB and a mutated debug object prove identity is decided before
parsing.

Commands, both green:

```sh
cmake --build build/hosttest --target mint_debug_identity_test mint_external_debug_test mint_pdb_test -j8
./build/hosttest/mint_debug_identity_test                       # Debug identity: 99 checks passed
ctest --test-dir build/hosttest -R "dwarf|pdb|debug_identity|external_debug|codeview|pe32|big_endian|msvc|rtti"
                                                                # 24/24 passed
```

Focused re-run log: `quality/runs/dbgdata01/ctest.log` (5/5 passed: `dwarf`, `external_debug`,
`debug_identity_contract`, `external_debug_integration`, `pdb_program_integration`).

The two existing integration tests were tightened rather than duplicated: `external_debug` asserts the
recorded debuglink/split-unit evidence and the exact split mismatch class, `pdb_main` asserts the
recorded GUID/age evidence and the `GUID differs` class on the mutated PE, and both keep the
Session/Program/persist/reopen path on the compiler-generated corpus.

## Limits

- Mach-O `LC_UUID` is not compared yet; a Mach-O sidecar relies on the absent/absent rule.
- No path search (`/usr/lib/debug`, build-ID fan-out) — the object must be selected explicitly.
- The acknowledgement is persisted in the private `.debug` metadata and reused on reopen, so an
  unverified binding stays visibly unverified; a later mismatch still fails the reopen.
