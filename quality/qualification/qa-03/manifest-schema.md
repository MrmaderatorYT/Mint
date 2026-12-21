# Corpus manifest schema (QA-03)

`quality/corpus/manifest.json` is the committed specification; the generator
turns it into `corpus/production/manifest.json` in the build directory. Both
shapes are checked by [manifest_check.py](../../corpus/manifest_check.py), so a
declaration cannot quietly drop out between the spec and the build.

## Required per program (spec) and per entry (generated)

| Field | Meaning | Spec | Generated |
| --- | --- | --- | --- |
| `origin` | where the bytes come from | required | inherited |
| `license` | SPDX id from the checker's list; `proprietary-customer` for a closed binary that cannot name one | required | inherited |
| `reason` | why the entry earns a place in the corpus, more than the id | required, >= 20 chars | inherited |
| `public` | `true` shipped, `false` closed or customer | required | inherited |
| `format` | `ELF64 little-endian` or `raw .text mapping` | required | inherited |
| `mint_arch`, `abi`, `target`, `toolchain` | ISA and ABI identity | target block | required per entry |
| `compiler_flags`, `strip_flags` | options the file was produced with | top level / per program | required per entry |
| `toolchain_versions` | exact `clang` and `lld` version strings | build time | required per entry |
| `variant` | `debug`, `stripped` or `release` | `variants` per program | required per entry |
| `stripped_from` | unstripped parent of a stripped file | - | required for `stripped` |
| `expect` | expected analysis properties, at least `expect.functions` | required | inherited |
| `limits` | `max_file_bytes` and `analysis_command_seconds`, positive integers | top level | required per entry |
| `source`, `source_sha256` | source file and its digest | required | required |
| `sha256` | digest of the built file | build time | required |
| `elf_machine`, `elf_type` | container facts | required | required |

## Distribution

`distribution.public` is the published artifact set, `distribution.private` the
withheld one, and every id appears in exactly one. `public: false` plus an id in
`distribution.public` is the leak the checker rejects; `public: true` outside
`distribution.public` is an omission it rejects too.

## Failure modes with their own message

- `missing reason`, `missing license`, `unknown license 'x'`, `missing origin`,
  `missing format`, `missing expect.functions`, `missing limits.x`, `missing
  public flag`, `missing distribution block`;
- `missing source_sha256` and `missing sha256` for an unhashed entry;
- `source_sha256 mismatch` and `sha256 mismatch` for a digest that moved;
- `non-public entry is reachable from the public artifact set`.

Exit codes: 0 complete, 1 violations, 2 unreadable JSON. The checker is wired as
`production_corpus_manifest` / `production_corpus_manifest_files` in CTest and is
called by `verify.py` before it analyses anything.
