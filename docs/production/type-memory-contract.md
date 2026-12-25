# Types and memory

Roadmap: TYPE-06, TYPE-04. Suites: `type_memory_contract`, `type_memory_generated_c`; for
[layouts that cross calls](#layouts-that-cross-calls-type-04) `layout_propagation_rules`,
`layout_propagation_oracle`, `compiled_layouts`, `interprocedural_type_evidence`, `interprocedural_type_session`.

A type (user, debug, library or inferred) describes how bytes are read. It never proves object identity,
lifetime, noalias or read-only.

- Memory analysis takes no type or prototype input. Its evidence is the same for every declaration.
- `const T*` is display only. A call that receives one keeps its barrier, and loads after it stay.
- Every load and store keeps its own statement and order; a field name replaces only the address text.
- The read of a word that the program cannot change is shown as the value of that word: constants of ARM and Thumb code
  behind a function, and the strings and addresses that it puts together from them. The memory is read-only from the
  start, and the loader puts nothing there but an address of the image itself. Memory that becomes read-only only once
  the loader is done stays a read, because code that runs early writes there too, and so does the place of an import.
  Suite: `string_addresses`.
- Declared structs and unions are exported with `may_alias`. Without it a C compiler assumes that accesses
  through two different struct types never overlap.
- A type on a local keeps the machine bits. `bool` is spelled `uint8_t`, because C `bool` stores 0 or 1.
  Signed, `char` and enum locals are read back through the unsigned type of their width.

## Limits

- Raw accesses of different widths to the same bytes are still ordinary C lvalues. They do not depend on
  types, but compile such output with `-fno-strict-aliasing`.
- A declared `bool` parameter keeps C `bool`: the ABI already requires 0 or 1 there.

## Layouts that cross calls (TYPE-04)

`layout via a_x0` in the pseudo-C lists the fields that lie behind a pointer, and `[from FUNCTION@INSTRUCTION]`
names the code that shows each of them. The layout is a hypothesis. It adds nothing to the memory analysis, to
declarations or to the identity of an object. `field_10` lies 0x10 bytes behind the pointer and `field_m10` as far
in front of it.

A function shows its own fields first. Others add to them:

| Source | What counts |
| --- | --- |
| A callee, behind an argument | every field it uses there, also through its own callees |
| A callee, behind its result | the fields that all objects it can return have in common; null adds nothing |
| Direct callers, behind an argument | the fields that every call site has; at most 8 callers, all of them readable |

Rules:

- **Offsets move fields.** `f(p + 16)` puts the fields of `f` 16 bytes further behind `p`. The address of a field
  does not begin an object, and fields may lie in front of a pointer.
- **Only what one path shows belongs together.** A field from the way that does not call says nothing about the
  argument. Paths go through exception handlers as well.
- **Contradictions leave the list of the function itself.** Two views of the same bytes, on ways that never meet or
  from functions that disagree, are counted in the header and never become a union. A narrow read inside a wider
  field is a part of it; nobody writes a part, and no field ends inside another one.
- **A copy is weak evidence.** Compilers join neighbours when they only move or clear them. Such an access names a
  field when nothing else lies there and contradicts nothing. Sixteen bytes at once and copies through a vector
  register say nothing about fields.
- **A kind needs agreement.** A field is a pointer, a fraction or a number only when no use disagrees and, for
  returned objects and callers, when every side shows it. A sign needs a comparison or an operation that somebody
  reads.
- **A pointer or null is the pointer.** One of two different pointers is an object of its own, and so is a pointer
  that runs through a list. Neither gives its fields back.
- **Declarations win.** A declared parameter or result that is no pointer shows and gets nothing. A function with a
  declaration takes no hints for its parameters.
- **Bounds say nothing instead of a part.** An object with more than 256 fields, or one that keeps growing in a
  recursion, has no layout from other functions; the others keep theirs.
- **Callers must be known.** When another function runs into the entry, or a caller has no readable body, none of
  them counts.

The rules need the [memory model of the calling convention](memory-effect-model.md). A function without it falls
back to the strict analysis: arguments of direct AArch64 calls, in registers that no earlier call could change,
without results, callers and exception handlers. On other architectures nothing crosses a call then.

### Limits

- A function that is only entered through a pointer looks like one without callers. Its direct callers are then
  taken for all of them.
- Paths ignore that two conditions can be related. A null that travels through a stack slot is not recognized.
- A place in front of a pointer with several values belongs to another object: in a loop the element before it lies
  there.
- A loop that the compiler unrolled looks like one large object.
- Arguments that arrive on the stack show nothing, except on 32-bit x86.
- An argument that a function only hands on has no layout in that function. Its callers do see the fields.
- A result that is handed on without a name of its own is a separate object in the callers.
- A field that the code only reads in parts looks like several fields.
- Fields of an enclosing object and of its base are listed flat: a constructor that cleans up a member shows the
  member, not where it begins.
- On 32-bit x86 most functions with an unknown callee or a floating-point result have only the strict analysis
  (BLK-13): see [known issues](known-issues.md). A function that stays incomplete shows nothing to its callers.
