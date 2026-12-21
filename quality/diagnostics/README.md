# Diagnostic bundles

Collected bug report bundles, one directory per report, produced by
[`tools/mint_diagnostic.py`](../../tools/mint_diagnostic.py). The process, the
allowlist, the opt-in contract and the log caps are documented in
[docs/production/bug-reports.md](../../docs/production/bug-reports.md) and
[docs/production/security-model.md](../../docs/production/security-model.md#diagnostic-export-field-classification-and-opt-in-contract).

A bundle always holds `bundle.md` (the report template, already filled), `bundle.json`
(the same facts for a machine) and `export-manifest.json` (every field with its
class and the opt-ins that were given). Optional artifacts appear only with their flag:
`log-window.txt` with `--log` and `notes.md` with `--notes`. The analysed file's bytes
are never here: only its name, size and SHA-256.

`20261214-sec07-sample/` is an example collected during SEC-07 with the consent split in
place; it shows the markers on a log that carried a private path, a token and an e-mail.
`20261214-rel08-sample/` is the earlier REL-08 example in the schema 1 layout, before
`export-manifest.json` and the per-field opt-ins existed. Neither is a defect record.
Real reports live next to them and are kept with the repository; there is no automatic
pruning.
