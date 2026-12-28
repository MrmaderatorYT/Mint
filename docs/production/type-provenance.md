# Type provenance, proof bounds and conflict retention

Scope: library-level (global) type facts in a Program's type library. Execution: TYPE-03
(§5.2), CORE-05 (§3).

## Origin classes

Five origin classes, fixed and totally ordered. Lower wins, always.

| Rank | Meaning |
| --- | --- |
| user declaration | The user typed the declaration, directly or through a library import. |
| authoritative debug fact | A supported declaration recovered from verified debug metadata. |
| analysis evidence | A layout an analysis pass derived from code. |
| runtime observation | A caller-supplied sample recorded with `Session::observeType`. |
| heuristic suggestion | A guess from naming or shape, with no argument. |

`TypeProvenanceRank` carries the label and `TypeProvenanceFact::precedence()` the order. The two
are deliberately separate because the second is not a plain function of the first.

## A proof bound is attached, not inferred by the reader

`TypeProvenanceFact::bound()` derives a `TypeProofBound` from the rank and its caveats:

| Bound | Ranks | Means |
| --- | --- | --- |
| `proven` | user, supported debug, supported analysis | An argument covers the recorded scope. |
| `sampled` | runtime observation, caveated debug, caveated analysis | True for what was observed or for the metadata as read. Never all-path. |
| `suggestive` | heuristic, caveated heuristic | No argument, only a shape that looked plausible. |

`TypeProvenance::proven(subject)` is the machine answer: it is true only when the effective fact is
bound-proven **and** no other fact records a different value at the same precedence. A tie is
contested and therefore not a proof even when both facts are individually proven. An unknown subject
reads as `suggestive`, because absence is not an argument.

The rule the whole file exists for: **a confidence number never changes the order or the bound.** A
heuristic at `confidence 100` still loses to analysis evidence at `confidence 0`, and it still reports
itself as `suggestive`. Confidence is the producer's own estimate, stored, rendered and persisted,
and nothing else.

A runtime observation ranks above a heuristic and below analysis evidence. One observed run is a
sample. Another branch of a conditional may hold another shape. A sampled type cannot complete a
static set of indirect targets.

## Dependencies

Each fact may name up to 8 dependencies of at most 96 bytes, e.g. `dwarf:0x1a2b`, `0x401000:ssa`,
`run:3@7f0012`. They are sorted and deduplicated. Re-adding a fact keeps the higher confidence
and merges the dependencies within the limit. Runtime samples merge only when their dependency
sets match. Separate samples can report the same type without losing the association between each
address, process, image and time.

### Runtime samples

`Session::observeType` records five dependencies using the existing type library format.

| Dependency | Scope |
| --- | --- |
| `run:<generation>@<address>` | Session generation and hexadecimal runtime address without a prefix. Generations are local to a session. |
| `status:observed` | Caller supplied the sample. Its proof bound remains `sampled`. |
| `target-module:<digest>` | SHA-256 identity of the explicitly selected image for an active mapping at this address. Unmapped, stale or unverified image identities become `unknown`. |
| `target-pid:<pid>` | Process ID from an established, current snapshot. An absent ID becomes `unknown`. |
| `time-unix-ms:<time>` | Local recording time in Unix milliseconds. A missing or nonpositive time becomes `unknown`. |

The project stores historical evidence. Reopening the project does not establish current target
identity. Legacy dependencies remain readable. The offline `observationStillApplies` check requires
a complete record, current identity in the same session, a caller-supplied sample extent and a known
change range. It rejects overlap or a range that overflows. It does not modify the project.
Mint has no general target-memory write operation or write event feed here. External changes do
not automatically invalidate stored evidence.

## A debug fact is still a fact with a caveat, not a truth

Imported metadata can be stale (the object or section was partial, unverified, or read with
warnings) or can name an encoding the build cannot represent (a bitfield layout, an unsupported
C++ ABI class, an incomplete type). Such a fact keeps the `authoritative debug fact` label but gains
a caveat, and the caveat costs it every place it cannot back:

```
user declaration   0
debug fact         1
analysis evidence  2
caveated debug     3
caveated analysis  4
runtime observation 5
caveated observation 6
heuristic          7
caveated heuristic 8
```

Every observation slot stays above every heuristic slot: a caveated sample is still a sample. A stale
debug layout loses to analysis evidence and is never rendered as a heuristic, and an unsupported one
keeps its name visible with `=<unsupported>` instead of an invented layout. Caveats are
`kCaveatStaleImport`, `kCaveatUnsupportedEncoding` and `kCaveatObservedFields`.

## Accepting a layout that analysis suggests

Pseudo-C lists the fields that a function uses through one pointer, with those that its callees and callers show
there ([how](type-memory-contract.md#layouts-that-cross-calls-type-04)). `layouts ADDRESS` returns the same
layouts as declarations, and nothing in the program uses them yet. `accept-layout ADDRESS ID [NAME]` adds
one as a type and types the pointer with it. Both changes are one edit, so one undo removes them.

An accepted layout stays analysis evidence with `kCaveatObservedFields`: the fields come from code, but other
fields and the full size are unknown. A debug fact or a declaration of the user replaces it. Accesses then
read `((Name*)(uintptr_t)p)->field_8`.

A layout is withheld, with a reason, when accesses overlap or contradict each other. A taken name is refused.
A pointer kept in a stack slot, and a function parameter that already has a prototype, get no field names this
way. Fields that are not aligned keep raw accesses.

## Retention and conflicts

A losing fact is kept. `DataTypeManager::define()` replaces only the user's own previous statement;
facts of other ranks stay, and two facts of one rank with different values both stay.
`TypeProvenance::conflicts()` reports, per subject, a winner plus every suppressed fact **and the
machine reason it lost**:

| `TypeProvenanceReason` | Meaning |
| --- | --- |
| `kOutranked` | The winner is another origin class at a strictly higher precedence. |
| `kCaveated` | Same origin class, but the caveat decided it. |
| `kEqualRank` | Identical precedence and a different value: a recorded tie. |

A tie is broken by insertion order so the library stays usable, but it is reported as a tie and as a
`kEqualRank` reason, never as a decision.

`~` render shape (`DataTypeManager::renderDefinitions()`, therefore `Session::typesText()` and the
JNI type view). The bound, the reason, the confidence and the dependencies are all part of the line:

```
Type provenance (user declaration > supported authoritative debug fact > analysis evidence > runtime observation > heuristic suggestion; proof bound proven / sampled / suggestive; confidence never promotes a rank; a suppressed fact is kept)
  winner  user declaration: Node=struct{a:u64} [proven]
  conflict  authoritative debug fact: Node=struct{a:u32} [proven] (outranked by a stronger origin) confidence 40/100 depends on dwarf:0x1a2b
  runtime observation: Header=struct{tag:u32} [sampled] depends on run:3@4000, status:observed, target-module:unknown, target-pid:unknown, time-unix-ms:1785000000000
```

A rank that only lives in memory is not provenance, so all of it is persisted (below).

## Persistence

Provenance lives in the same `type-library` Program annotation as the definitions, so it travels
through the ordinary transaction: `edit()`/`undo()`/`redo()`/`restore()` revalidate it, reopen
restores it, and the JSON export repeats it verbatim in `userAnnotations`. `Session::observeType`
goes through the same `editAnnotation` boundary, so an observation is a real revision and not a
session-local note.

Type library wire format:

* `MINT_TYPES 1 <pointer bytes>` — definitions only, read as an all-user library. Unchanged, and
  still what is written while every fact is a plain user declaration with no extra evidence.
* `MINT_TYPES 2 <pointer bytes>` — one record per fact, `U`/`D`/`A`/`O`/`H` with optional caveat
  digits `1`/`2`, then a space, the subject, `=`, and the declaration. Still read.
* `MINT_TYPES 3 <pointer bytes>` — the same record with two optional segments after the caveat
  digits: `;c<confidence 0..100>` and `;d<dependency>,<dependency>`. Both are omitted when empty, so a
  version 3 file without evidence is byte-identical to version 2. Emitted as soon as any fact is not a
  plain user declaration or carries confidence or dependencies.

All three versions re-derive the definitions from the facts, so the two cannot disagree.

A subject whose effective fact is unsupported has no definition and does not resolve; the fact, its
rank and its caveat still render.

## Limits

* Library types only. Local variable types (`MINTLOC1`) have one source today, the user, and rank
  as user declarations.
* Imported types are regenerated from the debug data on load, so `Program::setImportedTypes()`
  is the only entry point that may label facts as debug; it restamps instead of trusting the
  caller's text.
* `DataTypeManager::propose()` (analysis evidence) has no production caller yet: only the user,
  debug and observation producers are wired. TYPE-05 is expected to call `propose()` when a
  suggested layout is accepted.
* Native callers and the headless command `observe-type <address> <confidence> <declaration>`
  can record a sample explicitly, including while disconnected. The UI does not call
  `Session::observeType()`. Debugger reads do not create observations automatically.
* `DataTypeManager::erase()` forgets the name and every fact of it, imported facts included, so a
  debug type cannot resurrect on the next reconcile. The session already refuses to erase a
  name that debug metadata still reproduces.
* A DWARF type name containing `=` or a newline is dropped from provenance, because those are
  the record separators. The declaration itself is unaffected.
* An unsupported fact outranking the only lower fact leaves the name unresolved rather than
  showing the lower layout under the debug label. Both values stay in the conflict view.
* Bound is a property of the fact, not of a scope: `proven` says an argument exists for the scope
  the producer reasoned about, not that the layout holds for every access in the binary.
