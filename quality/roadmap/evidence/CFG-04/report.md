# CFG-04 — loops and regions

Outcome: the structurer places blocks by the dominator tree. It writes nested loops, loops with several exits,
early returns, short-circuit conditions, shared `switch` tails, `break` and `continue`. Irreducible edges stay
`goto` with the same edge effects.

Measured on 15 C functions compiled for AArch64 and x86-64 at `-O0`, `-O1`, `-O2` and `-Os` (120 bodies):

| | Before | After |
| --- | --- | --- |
| `goto` statements | 1173 | 133 |
| Bodies without `goto` | 9 | 58 |
| Bodies that fell back to a flat block list | 111 | 0 |

Checks:

- `control_flow_ast`: named shapes and random graphs; a walk of the tree must visit the same blocks as a walk
  of the graph.
- `control_flow_random_c`: the C of 3 000 random graphs is compiled and run on 6 inputs each. The block trace
  equals the direct walk. 680 graphs have irreducible regions.
- `semantic_differential`, `semantic_differential_fp`: recovered C of compiled functions equals its source.

Defect found by the random graphs and fixed: a merged condition lost the copies of an edge that had been merged
before.

Limits: a join that no loop, condition or `switch` explains keeps its `goto`. Nesting stops at 48 levels and
continues with labels. Exception edges are listed, not written as `try`/`catch`. Reviewed only by the author.
