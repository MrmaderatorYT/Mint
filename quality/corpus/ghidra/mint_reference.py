#!/usr/bin/env python3
"""Export Mint machine addresses from a verified QA-04 run, without executing its inputs."""
import argparse
from bisect import bisect_left
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import production_size as corpus
from scope04_verify import INSTRUCTION, STATUS, require


def locations(row):
    """Select the same focus as the production qualification, including raw .text."""
    mapping = []
    if row["source"].startswith("quality/corpus/portable/"):
        path = Path("portable") / row["file"]
        entry = row["helper"]
        if row["profile"].startswith("raw-"):
            arch = {"raw-a64-le": "arm64", "raw-x64": "x86-64"}[row["profile"]]
            mapping = ["--raw", arch, hex(row["base"]), hex(row["entry"])]
    else:
        path = (Path("programs") / row["profile"] / row["source"]).with_suffix(".elf")
        entry = int(row["entry"], 16)
    require(not path.is_absolute() and ".." not in path.parts, "non-local binary path")
    return path, entry, mapping


def instructions(probe, address, size):
    """Page through listing. The CLI returns at most 256 rows including data."""
    result = {}
    cursor, end = address, address + size
    while cursor < end:
        before = cursor
        for line in probe("listing", hex(cursor)).splitlines():
            pc, column, *_ = line.split("\t")
            pc = int(pc, 16)
            if pc >= end:
                break
            require(pc == cursor, f"listing discontinuity at {cursor:#x}")
            decoded = INSTRUCTION.fullmatch(column.strip())
            require(decoded and decoded[2] != "(bad)", f"undecoded instruction at {pc:#x}")
            cursor = pc + len(decoded[1].split())
            # A function extent can contain unreachable padding before a target.
            if not decoded[2].startswith("db "):
                result[pc] = (cursor, decoded[2])
        require(before < cursor <= end, "incomplete listing or invalid function extent")
    return result


def branch_edges(cfg, listing):
    """Project non-sequential CFG transfers onto the actual branch instructions."""
    graph = {}
    for line in cfg.splitlines():
        block, start, end, *targets = map(int, line.split())
        require(block not in graph and start in listing and start <= end, "invalid CFG block")
        graph[block] = (start, end, targets)
    starts = sorted(listing)
    edges = set()
    for start, end, targets in graph.values():
        # The ARM lifter gives predicated actions and returns zero-byte IR
        # blocks. Only the synthetic block at the actual branch PC may have
        # an outgoing machine branch. Incoming predicate edges are internal.
        pc = start if start == end else starts[bisect_left(starts, end) - 1]
        next_pc, instruction = listing[pc]
        mnemonic = instruction.split()[0]
        require(start == end or (pc >= start and next_pc == end), "misaligned CFG block end")
        for target in targets:
            require(target in graph, "unknown CFG successor")
            dest, stop, _ = graph[target]
            if dest == stop or dest == next_pc:
                continue
            if start == end and not mnemonic.startswith(("b", "cb", "tb")):
                continue
            require(mnemonic not in ("bl", "blx", "jal", "jalr", "call", "ret"),
                    "call/return used as intra-function branch")
            edges.add((pc, dest))
    return [list(edge) for edge in sorted(edges)]


def edge_details(listing, edges):
    """Keep differences between decoded direct jumps and the lifted CFG explicit."""
    direct = set()
    for pc, (following, instruction) in listing.items():
        mnemonic = instruction.split()[0]
        if mnemonic in ("bl", "blx", "jal", "jalr", "c.jal"):
            continue
        if not mnemonic.startswith(("j", "b", "cb", "tb", "loop", "c.j", "c.b")):
            continue
        operand = re.search(r" (0x[0-9a-f]+)$", instruction)
        if operand:
            dest = int(operand[1], 16)
            if dest in listing and dest != following:
                direct.add((pc, dest))
    recovered = set(map(tuple, edges))
    indirect = recovered - direct
    require(all(listing[pc][1].split()[0] in ("br", "jmp") for pc, _ in indirect),
            "unexpected CFG-only transfer")
    return dict(listing_only_edges=[list(pair) for pair in sorted(direct - recovered)],
                indirect_edges=[list(pair) for pair in sorted(indirect)])


def extract(directory, mint, indexed):
    index, row = indexed
    rel, address, mapping = locations(row)
    binary = (directory / rel).resolve()
    require(directory in binary.parents and corpus.sha256(binary) == row["binary_sha256"],
            f"binary drift: {rel}")

    def probe(*args):
        result = subprocess.run([mint, binary, *mapping, *args], capture_output=True,
                                text=True, timeout=60)
        require(result.returncode == 0, f"{args} failed: {result.stderr[-500:]}")
        return result.stdout

    try:
        image = json.loads(probe("json"))
        functions = image["functions"]
        function = next((fn for fn in functions if fn["entry"] == address), None)
        require(function and not function["incomplete"], "no complete function at focus")
        listing = instructions(probe, address, function["size"])
        require(len(listing) == function["instructions"] == row["instructions"],
                f"listing count {len(listing)} disagrees with {row['instructions']}")
        cfg = probe("cfg", hex(address))
        require(len(cfg.splitlines()) == row["blocks"], "unexpected CFG block count")
        edges = branch_edges(cfg, listing)
        status = STATUS.fullmatch(probe("decompile", hex(address)).splitlines()[0])
        require(status and status[1] == row["decompile"], "decompilation verdict changed")
        require(corpus.sha256(binary) == row["binary_sha256"], "image changed during analysis")
        return dict(index=index, source=row["source"], profile=row["profile"], path=rel.as_posix(),
                    functions=len(functions),
                    binary_sha256=row["binary_sha256"], address=address, name=function["name"],
                    size=function["size"], starts=sorted(listing), edges=edges,
                    decompile=status[1], calls=sorted({functions[i]["entry"] for i in function["calls"]}),
                    **edge_details(listing, edges),
                    **({"base": row["base"], "entry": row["entry"]} if mapping else {}))
    except (RuntimeError, KeyError, ValueError, IndexError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{index} {rel}: {exc}") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--mint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    directory, mint = args.run.resolve(), args.mint.resolve()
    report = corpus.read(directory / "results.json")
    corpus.audit(report)

    def check_engine():
        identity = report["toolchains"]
        require(corpus.sha256(mint) == identity["mint_sha256"] and
                corpus.sha256(mint.with_name("libmint_engine.dylib")) == identity["engine_sha256"],
                "Mint tool or engine differs from the qualified run")

    check_engine()
    with ThreadPoolExecutor(max_workers=args.jobs) as workers:
        rows = list(workers.map(lambda pair: extract(directory, mint, pair), enumerate(report["rows"])))
    check_engine()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temp = args.output.with_suffix(".json.tmp")
    temp.write_text(json.dumps(rows, separators=(",", ":")) + "\n")
    temp.replace(args.output)
    print(f"Mint reference: {len(rows)} functions, {sum(len(r['starts']) for r in rows)} instructions, "
          f"{sum(len(r['edges']) for r in rows)} branch edges")


if __name__ == "__main__":
    main()
