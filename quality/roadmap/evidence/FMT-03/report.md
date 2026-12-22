# FMT-03 — PE containers against the LLVM readers

Outcome: imports by name and number, delay imports, exports with and without names, forwarders, base relocations,
TLS callbacks, CodeView identity, runtime functions and exception handlers agree with `llvm-readobj` for x64, ARM64
and x86 images in four linker modes (11 images, 1151 facts, `container_matrix`).

Fixed on the way:

- A forwarded export was an undefined symbol without its target. The target is kept and shown.
- ARM64 exception records were not read past the length. Epilog scopes, unwind codes and the handler are checked now.
- An ARM64 record with a reserved flag or version still gave a function range. It gives none, and the report says so.
- An ARM64 length that ends in the middle of running code no longer cuts the function (found by `optional_metadata`).

Windows argument placement is covered by ABI-01 (`abi_matrix`, x64 Windows) and `signature_inference`; an x64 function
without a prototype uses the Windows registers. x64 records with an unknown version keep the range of the exception
directory itself and are marked as not validated.

Limits: images come from `lld-link`; MSVC `link` is not available on this machine (QA-05). Unwind programs are checked,
not executed. x86-32 `SafeSEH` tables are not read. Reviewed only by the author.
