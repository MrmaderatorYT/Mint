"""Compare two independent static measurements of the QA-04 images.

Exact set differences remain visible even when an optimizer can explain them.
No C text, executable or local filesystem path is copied into the report.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import production_size as corpus
from verify import require

FIELDS = ("starts", "edges", "calls")


def check_log(text, expected):
    """A script can run even after Ghidra has timed out during auto-analysis."""
    for stage in ("Analysis", "Post-analysis"):
        found = re.findall(rf"REPORT: {stage} succeeded for file: .*/q(\d+)\.", text)
        require(sorted(map(int, found)) == sorted(expected), f"incomplete Ghidra {stage} log")
    dwarf = set()
    for part in re.split(r"(?m)^INFO +IMPORTING: file:", text)[1:]:
        match = re.search(r"/q(\d+)\.", part.splitlines()[0])
        if match and re.search(r"(?m)^ERROR .*\(DWARFImportSummary\)", part):
            dwarf.add(int(match[1]))
    return dwarf


def differences(left, right):
    return {"mint_only": sorted(left - right), "ghidra_only": sorted(right - left)}


def measure(index, sample, mint, ghidra):
    focus = sample["helper"] if "helper" in sample else int(sample["entry"], 16)
    for row in (mint, ghidra):
        require(row["index"] == index and row["binary_sha256"] == sample["binary_sha256"]
                and row["address"] == focus, f"wrong image or focus at row {index}")
    require(all(mint[name] == sample[name] for name in ("source", "profile", "decompile")),
            f"wrong Mint source, profile or result at row {index}")
    require(len(mint["starts"]) == sample["instructions"], f"wrong instruction count at row {index}")
    row = dict(index=index, source=sample["source"], profile=sample["profile"],
               address=focus, functions=[mint["functions"], ghidra["functions"]],
               mint=sample["decompile"], ghidra_found=ghidra["found"],
               ghidra_decompiled=ghidra.get("decompiled", False))
    if not ghidra["found"]:
        return row
    diff = {}
    for name in FIELDS:
        a, b = mint[name], ghidra[name]
        if name == "edges":
            a, b = list(map(tuple, a)), list(map(tuple, b))
        if name == "starts":
            require(focus in a and focus in b, f"missing entry instruction at row {index}")
        row[name] = [len(set(a)), len(set(b))]
        if set(a) != set(b):
            diff[name] = differences(set(a), set(b))
    if diff:
        row["differences"] = diff
    # Preserve branch elimination separately from the raw comparison.
    if mint["listing_only_edges"]:
        row["listing_only_edges"] = mint["listing_only_edges"]
    if mint["indirect_edges"]:
        row["indirect_edges"] = mint["indirect_edges"]
    return row


def summarize(rows):
    matches = [r for r in rows if r["ghidra_found"]]
    exact = [r for r in matches if "differences" not in r]
    unequal_programs = {r["source"] for r in rows if not r["ghidra_found"] or "differences" in r}
    summary = dict(programs=len({r["source"] for r in rows}), images=len(rows),
                   ghidra_found=len(matches), ghidra_decompiled=sum(r["ghidra_decompiled"] for r in rows),
                   mint_status=dict(Counter(r["mint"] for r in rows)),
                   identical_structure=len(exact), programs_with_differences=len(unequal_programs))
    for name in FIELDS:
        summary[name] = dict(mint=sum(r[name][0] for r in matches),
                             ghidra=sum(r[name][1] for r in matches),
                             matching_sets=sum(name not in r.get("differences", {}) for r in matches))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--mint-reference", type=Path, required=True)
    parser.add_argument("--ghidra", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = args.run / "results.json"
    ghidra_path = args.ghidra / "reference.json"
    report = corpus.read(manifest)
    corpus.audit(report)
    samples = report["rows"]
    mint = corpus.read(args.mint_reference)
    ghidra = corpus.read(ghidra_path)
    require(len(samples) == len(mint) == len(ghidra), "missing or extra measurements")
    rows = [measure(i, sample, mint[i], ghidra[i]) for i, sample in enumerate(samples)]
    for batch in ("native", "raw-a64-le", "raw-x64"):
        indices = [r["index"] for r in rows if
                   (r["profile"] if r["profile"].startswith("raw-") else "native") == batch]
        for index in check_log((args.ghidra / (batch + ".log")).read_text(), indices):
            rows[index]["dwarf_import_error"] = True
    languages = {}
    for sample, result in zip(rows, ghidra):
        loader = (result["language"], result["compiler"], result["format"], result["slide"])
        languages.setdefault(sample["profile"], set()).add(loader)
        if sample["ghidra_decompiled"]:
            text = (args.ghidra / f"q{sample['index']:04}.c").read_text()
            require("{" in text and "}" in text, "missing Ghidra body")
            if "WARNING:" in text:
                sample["warning"] = True
    summary = summarize(rows)
    summary["ghidra_bodies_with_warnings"] = sum(r.get("warning", False) for r in rows)
    summary["ghidra_images_with_dwarf_errors"] = sum(r.get("dwarf_import_error", False) for r in rows)
    header = dict(qualification_sha256=corpus.sha256(manifest),
                  mint_reference_sha256=corpus.sha256(args.mint_reference),
                  ghidra_reference_sha256=corpus.sha256(ghidra_path), summary=summary,
                  loaders={p: sorted(values) for p, values in sorted(languages.items())},
                  profiles={p: summarize([r for r in rows if r["profile"] == p]) for p in sorted(languages)})
    body = ",\n".join("    " + json.dumps(r, separators=(",", ":")) for r in rows)
    args.output.write_text(json.dumps(header, indent=2)[:-2] + ',\n  "rows": [\n' + body + '\n  ]\n}\n')
    print(json.dumps(summary, indent=2))
    require(summary["ghidra_decompiled"] == len(rows), "missing Ghidra results, see report")


if __name__ == "__main__":
    main()
