# TYPE-05 — Accepting suggested layouts

Outcome: a layout seen through a pointer can be viewed and accepted as a type, and then supported accesses use
its field names. Behaviour and limits: `docs/production/type-provenance.md`.

`layout_acceptance` compiles `app/hosttest/fixtures/layouts.c` for AArch64 and x86-64 at `-O1` and `-O2`.

| Checked fact | Count |
| --- | --- |
| Accepted layouts whose fields all exist in the source structure | 20 |
| Fields then used by name | 68 |
| Overlapping accesses withheld, with acceptance refused | 4 |
| Recovered bodies with the same results and memory as the source, half of them after acceptance | 40 |

It also checks that a suggestion alone changes nothing, that the accepted type stays marked as inferred after
reopening, that a user declaration replaces it, that a taken name is refused, and that one undo removes both the
type and its use.

`CodeNavigationDeviceTest` accepts a layout on the tablet SM-T720 and removes it with undo.

Defect found and fixed: a variable typed as a pointer was assigned an integer without a conversion where paths
join and after calls, so the recovered C did not compile.

Limits: pointers kept in stack slots, unaligned fields and parameters with a prototype get no field names this
way. Reviewed only by the author.
