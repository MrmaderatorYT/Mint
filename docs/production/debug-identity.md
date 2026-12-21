# External debug object identity

Mint never opens a debug sidecar path on its own. The user selects the object; Mint must then prove
that the object belongs to the loaded image before any metadata is combined. This page states the
rule `DBGDATA-01` implements and what is deliberately not covered.

## Evidence and outcomes

Each available identity is evaluated separately and recorded in `DwarfReport::identities`
(`mint/debug/dwarf_reader.h`). The report also carries `identityVerified`, and
`dwarfReportText()` renders an `Identity: verified|unverified` line followed by one line per
evidence kind.

| Evidence | Source of the target value | Compared against |
| --- | --- | --- |
| `debuglink CRC` | `.gnu_debuglink` name + zlib CRC in the image | CRC-32 of the whole selected file |
| `build-ID` | `.note.gnu.build-id` (NT_GNU_BUILD_ID) in the image | the same note in the selected object |
| `split-unit ID` | DWARF 5 skeleton unit type `DW_UT_skeleton` ID | the dwo unit type `DW_UT_split_compile` ID |
| `PE RSDS GUID/age` | `IMAGE_DEBUG_TYPE_CODEVIEW` RSDS record of the PE | identity stream GUID and age of the PDB |

Decision table:

| Image | Selected object | Result |
| --- | --- | --- |
| value | same value | accept, `matched` |
| value A | value B | reject: `identity mismatch`, `mismatched` |
| value | absent | reject: `present only in the image` |
| absent | value | reject: `present only in the debug object` |
| absent | absent | reject `identity is unproven`; accepted only with the explicit acknowledgement, and the report stays `unverified` + `partial` |

The acknowledgement (`allowUnverified`, persisted as the `unverified` flag of the project's private
`.debug` metadata and re-applied on reopen) therefore covers exactly one case: no identity evidence
exists on either side. It never repairs a mismatch.

A matching debuglink does not excuse a disagreeing build-ID, and a matching GUID does not excuse a
different age: every available evidence kind must agree. Identity is settled before the sections are
parsed, so a foreign object is reported as an identity failure rather than as a downstream parse
error, and a rejected import leaves the previous report untouched.

## Deliberate boundaries

- A split unit legitimately lacks the link-time build-ID note, so for split imports the build-ID is
  recorded but only enforced when both sides carry one. The skeleton/split-unit ID decides.
- PE RSDS GUID and age are compared as separate components; `DBI` ages are additionally checked
  against the identity stream.
- The debuglink *name* is diagnostic only. The CRC is the identity: the same bytes under another
  name are the same object.
- Mach-O UUIDs are not compared yet; a Mach-O sidecar falls back to the absent/absent rule.
- No path is searched (`/usr/lib/debug`, `.debug/`, build-ID fan-out). The selected object must be
  handed over as bytes.

## Tests

`app/hosttest/debug_identity_main.cpp` (`debug_identity_contract`) builds every fixture from bytes:
ELF containers with a debuglink, a build-ID note or a split-unit pair, and an MSF7 PDB with a PE
carrying an RSDS record. Each evidence kind has an accept case, a mismatch case that must also fail
under the acknowledgement, and a one-sided case; the PDB sides additionally separate GUID from age.
`app/hosttest/external_debug_main.cpp` and `app/hosttest/pdb_main.cpp` keep the compiler-generated
corpus and the Program/Session integration on top of that.
