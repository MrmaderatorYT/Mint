# Types and memory

Roadmap: TYPE-06. Suites: `type_memory_contract`, `type_memory_generated_c`.

A type (user, debug, library or inferred) describes how bytes are read. It never proves object identity,
lifetime, noalias or read-only.

- Memory analysis takes no type or prototype input. Its evidence is the same for every declaration.
- `const T*` is display only. A call that receives one keeps its barrier, and loads after it stay.
- Every load and store keeps its own statement and order; a field name replaces only the address text.
- Declared structs and unions are exported with `may_alias`. Without it a C compiler assumes that accesses
  through two different struct types never overlap.
- A type on a local keeps the machine bits. `bool` is spelled `uint8_t`, because C `bool` stores 0 or 1.
  Signed, `char` and enum locals are read back through the unsigned type of their width.

## Limits

- Raw accesses of different widths to the same bytes are still ordinary C lvalues. They do not depend on
  types, but compile such output with `-fno-strict-aliasing`.
- A declared `bool` parameter keeps C `bool`: the ABI already requires 0 or 1 there.
