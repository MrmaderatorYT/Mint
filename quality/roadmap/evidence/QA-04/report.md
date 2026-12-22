# QA-04 — Production corpus size

State: blocked. The corpus has 7 different programs: 2 of this repository and 5 upstream projects (libc++, the LLVM
OpenMP runtime, compiler-rt, Lua, googletest). The task needs 200, with at least 60 for each main instruction set
and 10 for each further combination.

The manifests, digests, licenses and checks per program exist (`quality/corpus`), so adding programs is data work.

To unblock: permission to download about 200 source projects with recorded licenses, and disk and build time for
them. Android system libraries cannot be used without a license decision.
