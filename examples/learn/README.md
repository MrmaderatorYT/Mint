# Mint Learn

Open **Learn** on the start screen. The 25 practice projects contain small
AArch64 ELF files with no external dependencies. All exercises use static
inspection. Each step opens the corresponding view in the workspace. The guide
saves progress by lesson ID, so changing the display order preserves earlier work.

The first chapter covers registers and expressions (1–7), followed by decisions
(8–12), loops (13–15), memory and types (16–21), then strings, calls and a
combined exercise (22–25). Lessons 4, 9, 14, 20 and 23 also check a change to a
practice copy. The other 20 lessons require only reading and a correct answer.

| # | Source | Entry function | What to look for |
| --- | --- | --- | --- |
| 1 | [`orient.S`](orient.S) | `starting_lives` | Find a function by name, then distinguish its address from its return value. |
| 2 | [`registers.S`](registers.S) | `bonus_total` | Follow a copy of the input and identify an intermediate value. |
| 3 | [`immediate.S`](immediate.S) | `spare_seats` | Read the order of subtraction and addition using literal operands. |
| 4 | [`arithmetic.S`](arithmetic.S) | `scale_score` | Trace a doubled score. Change the bonus from 3 to 5. |
| 5 | [`shift.S`](shift.S) | `full_boxes` | Interpret a logical right shift as grouping items into boxes. |
| 6 | [`mask.S`](mask.S) | `blue_channel` | Use a mask to isolate one channel of a packed color. |
| 7 | [`combine.S`](combine.S) | `perimeter` | Reconstruct a rectangle perimeter from two inputs. |
| 8 | [`zero.S`](zero.S) | `delivery_fee` | Trace the empty and nonempty order paths through a zero test. |
| 9 | [`branch.S`](branch.S) | `choose_level` | Check a signed threshold at equality. Move the threshold from 8 to 10. |
| 10 | [`unsigned.S`](unsigned.S) | `parcel_rate` | Identify the exact boundary of an unsigned comparison. |
| 11 | [`select.S`](select.S) | `smaller_count` | Find a conditional selection inside a single basic block. |
| 12 | [`range.S`](range.S) | `award_tier` | Recover a middle interval from two successive comparisons. |
| 13 | [`countdown.S`](countdown.S) | `count_pairs` | Count taken back edges separately from loop passes. |
| 14 | [`loop.S`](loop.S) | `repeat_add` | Follow a fixed increment. Change the initial counter from 3 to 5. |
| 15 | [`series.S`](series.S) | `sum_terms` | Trace a changing addend and a running total side by side. |
| 16 | [`byte.S`](byte.S) | `read_red` | Compare an unsigned byte load with its zero extension in IR. |
| 17 | [`signedbyte.S`](signedbyte.S) | `read_temperature` | Read the same bit pattern as a signed sensor measurement. |
| 18 | [`offset.S`](offset.S) | `third_sample` | Match the offset in bytes to an array index and check for writes. |
| 19 | [`fields.S`](fields.S) | `tile_area` | Infer the size and position of two adjacent fields. |
| 20 | [`memory.S`](memory.S) | `update_pair` | Follow two reads and one write. Change an addition to a subtraction. |
| 21 | [`store.S`](store.S) | `record_visit` | Distinguish the field being updated from the value returned. |
| 22 | [`strings.S`](strings.S) | `label_address` | Find an embedded label in Strings and follow the reference to its address. |
| 23 | [`calls.S`](calls.S) | `boost_score` | Find a call in the graph and change the bonus after it from 1 to 4. |
| 24 | [`helper.S`](helper.S) | `shelves_needed` | Read both sides of a call to explain rounding up a shelf count. |
| 25 | [`invoice.S`](invoice.S) | `invoice_total` | Combine a helper, a price threshold and a fee to explain two invoices. |

## Rebuild and check

Run `sh examples/learn/build.sh` from the repository root with Android NDK
28.2.13676358. The script defaults to the macOS SDK path. Pass the NDK toolchain
`bin` directory as the first argument on other hosts. The ELF files are checked
in under [the app assets](../../app/src/main/assets/learn/).

[LearnLesson](../../app/src/main/java/com/ccs/mint/ui/LearnLesson.java) records
the ordered topics, stable IDs, function addresses, three view targets and
answer index. Keep both translations in the same order as `LearnLesson.Text`.
The `records` lesson keeps its original asset name `memory.elf`.

Run the Android instrumentation classes
[LearnLessonDeviceTest](../../app/src/androidTest/java/com/ccs/mint/ui/LearnLessonDeviceTest.java)
and [LearnCourseDeviceTest](../../app/src/androidTest/java/com/ccs/mint/ui/LearnCourseDeviceTest.java)
after a change. They check both languages, addresses, instruction evidence,
view contents, practice edits, search, progress and the first walkthrough.
