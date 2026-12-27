# Call summary contract of the strict analysis (MEM-01)

Status: implemented in `app/src/main/cpp/mint/ir/memory_analysis.{h,cpp}`, pinned by
`memory/effects host suites` (`interprocedural_memory_effects`, `memory_phi_semantics`).

The optional interprocedural memory model keeps caller-side memory facts across a verified
native body. That only works if a callee summary is a real value of a real lattice with a
documented entry value, join, escape rule and return rule. This page is the contract; the
header carries the same text next to the type.

It covers what the code proves. The model that also trusts the calling convention and library
contracts is a separate analysis: [memory-effect-model.md](memory-effect-model.md).

## Lattice

A caller-visible summary of one callee is a `MemorySummaryState`, ordered by information:

| value      | meaning                                                        |
| ---------- | -------------------------------------------------------------- |
| `kUnknown` | bottom/entry value: the write set is not a fact, the consumer widens |
| `kClean`   | a validated may-write set that is empty                        |
| `kWrites`  | a validated, non-empty may-write set                           |
| `kReachable` | convention model only: anything the callee can name may change, nothing else |

`MemoryCallEffect.complete()` is true for `kClean` and `kWrites`. `writes` is the whole write set
only then.

`MemorySummaryReason` records why a summary stayed `kUnknown`: `kNoBody`, `kUnrootedWrite`,
`kUnmodeledEffect`, `kReturnContract`, `kBudget`, `kNotConverged`. A reason is `kNone`
whenever the state is known, so a failure class is never inferred from a counter.

## Rules

1. **Entry value.** Every call site starts `kUnknown`. No path under-approximates by
   assuming an empty write set.
2. **Join.** Write sets are unioned, but only between known values. `join(unknown, x) =
   unknown`: an unknown callee is never absorbed into a clean sibling, and an empty
   intermediate set can never outvote it. Component publication is simultaneous and
   all-or-nothing: one unknown member keeps every member `kUnknown` and every caller of a
   member widens.
3. **The seed is not a fact.** The bounded fixed point seeds each SCC member with the empty
   set as an *approximant*. An empty intermediate set is not a read-only claim. `kClean`
   and `kWrites` exist only after a round revalidated the whole component against its own
   fixed point, with every body, nested effect, call binding and return contract valid.
4. **Possible writes.** Writes are may-writes along every finite execution prefix. The set
   is a footprint: no termination, heap allocation, ownership or private-frame/disjointness
   fact follows.
5. **Escapes.** A pointer argument that is stored through keeps an input-relative write
   range, and a pointer argument stored into a global keeps its absolute range. A possible
   write whose address cannot be rooted in an absolute range or a stable input-relative
   range (a pointer loaded inside the callee, a computed pointer, `SP`/`LR`/`PC` as an
   explicit input, an out-of-range displacement) is an escape: the *whole* effect becomes
   `kUnknown(kUnrootedWrite)` and is counted in `MemoryAnalysis.escapedCalls`. The range is
   never dropped to look less effectful.
6. **Completeness.** Missing bodies, foreign architecture or byte order, malformed bodies,
   nested indirect/unknown calls, intrinsics, fences, trap, internal branches that leave the
   body, and every bounded resource limit widen to `kUnknown` with a reason. A partial write
   set is never published.
7. **Return behaviour.** The return contract (ABI-preserved registers and, on x86, stack
   balance) is validated at each reachable `kReturn`. A path that never returns still
   contributes its writes but does not inherit the fallthrough return contract; a body with
   no reachable return satisfies the contract vacuously and is not `kClean`. A rejected
   return is counted in `MemoryAnalysis.returnContractRejections`.
8. **Binding.** A sidecar binds to the exact caller and to immutable callee body snapshots
   (`MemoryAnalysis::matches` plus per-body fingerprints). Any relevant change forces
   recomputation; the states are transient and are not serialized.

x86 adds the implicit return-slot write at every call depth, so a complete x86 call is
`kWrites` even for an otherwise read-only body, and that slot may alias any symbolic range
when the caller's `SP` is not exact. Unbounded x86 return-slot growth in a recursive
component does not converge and stays `kUnknown(kNotConverged)`.

## Fixed point, bounds and determinism

The component solver is a bounded simultaneous may-write fixed point. Its bounds and
publication rules are part of the contract, not tuning:

- At most 64 rounds per component, at most 64 published ranges per member, at most 64
  cached bodies, at most 16 nested discovery levels and one shared work budget. A growing
  footprint trips the range bound (`kBudget`); growth that never stabilizes under that bound
  trips the round bound (`kNotConverged`). Neither is ever reported as a successful finish.
- The join is a deterministic set union over an ordered range key. The published write set
  and the published reason do not depend on the order in which the component members are
  visited. A failed round aggregates every member failure and keeps one reason by fixed
  precedence: `kNoBody`, `kUnmodeledEffect`, `kReturnContract`, `kUnrootedWrite`, `kBudget`,
  `kNotConverged`.
- A disagreement between members is kept, not resolved. Two ranges on the same root that
  overlap without being identical both stay published so both kill the caller's bytes;
  `MemoryCallEffect.overlaps` counts those pairs. The write set is a footprint, so the
  disagreement is a diagnostic, not a lattice conflict.
- Publication is transactional: a component publishes all members or none, and only after a
  round revalidated the whole component. Every caller of a member of a failed component
  widens, including callers of members that were themselves clean.

## Observables

`MemoryAnalysis::calls[i].state` / `.reason` / `.overlaps`, and the counters `readOnlyCalls`
(`kClean`), `selectiveCalls` (`kWrites`), `callBarriers` (unknown, including `escapedCalls`
and `returnContractRejections`). `toText` prints the state, the reason, the write count, the
overlap count and the counters.

## Evidence

`app/hosttest/interprocedural_memory_main.cpp`, `summaryLattice`, covers every rule on all
seven supported host architectures:

- a clean leaf publishes `kClean` with `kNone`; `complete()` agrees with the state;
- `join(clean, unknown)` is unknown in both SCC directions, with no partial write set, no
  clean counter and a widened caller;
- the empty seed is not a clean claim inside a recursive member;
- a clean self-recursive SCC publishes only after revalidation (and stays `kNotConverged`
  on x86 for the return-slot reason above);
- an unmodeled intrinsic is `kUnmodeledEffect`, distinguishable from an escape;
- escaped pointer arguments and escaped pointers stored to a global keep their ranges; only
  an unrootable pointer widens;
- a non-returning path keeps its effect and is not asked for the return contract, while a
  returning path that clobbers a preserved register is rejected;
- footprint exhaustion reports `kBudget`;
- an edited callee widens the recomputed state while the old sidecar stays bound to its
  snapshot.

`app/hosttest/memory_phi_main.cpp` covers the local alias/reaching-store side that consumes
the same states.

`app/hosttest/interprocedural_memory_main.cpp`, `boundedFixedPoint`, pins the fixed point
itself on all seven host architectures (MEM-02):

- the same SCC shape laid out twice with the member roles swapped publishes an identical
  state, reason, write set and caller outcome: mixed failures, a conflicting union, an
  identical-range union and a clean component;
- a component that exhausts the range bound publishes nothing on any member, keeps its
  callers unknown, and propagates the budget through a nested caller;
- one new offset per round stops at the round bound with `kNotConverged`, two per round at
  the range bound with `kBudget`, and both keep the caller bytes unknown;
- one level below the depth bound still converges, one level past it degrades to an unknown
  barrier without recursing;
- a same-root width disagreement keeps both ranges, counts the overlap and kills the shared
  caller byte while the disjoint byte survives.

`app/hosttest/interprocedural_types_main.cpp`, `sccFixedPoint`, pins the same properties for
the type-evidence component: a width conflict between two members is recorded once with its
provenance and is independent of the member order; a disjoint union converges in both
orders; an offset that keeps growing stops at the offset cap without exporting a layout or a
call binding; a stable component still converges inside three rounds.

## Dependencies and reuse (MEM-05)

A summary, a memory fact or a type hypothesis is reused only while all of its inputs are unchanged.

| Kept object | Bound to | How a change is noticed |
| --- | --- | --- |
| `MemoryAnalysis` | the exact caller SSA and every callee body snapshot | `matches()` fingerprints; a mismatch means recomputation |
| type evidence of the function itself | nothing, it is computed inside one decompilation | not stored |
| bodies, signatures, memory effects and types of callees (`callee-facts`) | the analyzed program, its declarations, types and options | the invalidation table: an edit that can change one of them forgets all of them |
| stored pseudo-C, prototype evidence, program reports | bytes, call graph, prototypes, ABI, types, libraries, options | the invalidation table |
| `*.analysis` cache | input, overlay, options, engine id | dependency key; it holds no summaries or types |

A caller can depend on a body several calls away, so a code patch, prototype, type or option edit
replaces stored pseudo-C for the whole program, not only for the edited function.

What is kept about callees changes no answer, only the time until it is there:

- An answer is kept together with everything it rests on: which body and which answer it had for each
  further callee. It counts only where all of them are the same again.
- The bounds above end the same question in the same place. An answer that is used again brings along the
  work, the bodies and the depth that it took. One that a bound of work cut short is not kept.
- The store has bounds of its own, among them 8 answers of each kind for one function, and 200,000 values in
  the memory answers of all functions together. What was not used for the longest time goes first.

A stop request withholds callee bodies. The result is weaker than its inputs allow: it is reported
`partial` and never stored. When the session goes on, what is kept about callees is forgotten as well.

`memory_dependencies` edits each input of a caller two calls away and compares the Session with an
independent full analysis after the edit, and checks undo, redo and reopen. It also proves that the
comparison fails when invalidation is switched off.

`callee_cache` asks the memory model and the type evidence about random programs for eight targets, in any
order, with and without kept answers, and compares every field of the result. The amount of work at which a
bound ends the question has to be the same as well. `memory_effect_oracle` and `layout_propagation_oracle`
ask again with kept answers, too, and compare them with an execution of the programs.
`invalidation` and `memory_dependencies` check which edits forget and which ones keep.

## Limits

General points-to, ownership and value propagation through summarized writes are out of scope.
Heap objects and private stack frames belong to the convention model. A pointer written into
summarized memory records the destination bytes only, not the new alias. `kClean` says nothing
about effects outside ordinary modeled memory (syscalls, MMIO, thread stacks).
