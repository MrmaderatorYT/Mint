# DBGDATA-06 — source navigation

Outcome: an address leads to its source line and a line to its addresses, only through folders the user chose.
Behaviour: `docs/production/debug-data.md`, "Source files".

- `source_navigation`: several units at one address, overlapping rows, end markers, line 0, prefix rules, Windows
  paths, 20 000 random paths that must not leave the folder, links that lead out, damaged list.
- `source_navigation_compiled`: two units with files of the same name and one header inlined in both, at `-O0` and
  `-O2`. The recorded files exist on the test machine and are still not opened before a folder is chosen. Moved,
  missing and shortened files, a reopened project and a damaged list are covered.
