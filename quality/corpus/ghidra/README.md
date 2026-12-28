# Cross-checking the QA-04 corpus with Ghidra

Run the [full corpus build](../README.md#size-and-coverage-across-profiles)
first. Keep the same Mint executable, engine, unmodified images and
`results.json` throughout. The reference run uses local Ghidra 12.2 PUBLIC
and JDK 25 on macOS. No plugin, source download or device is needed for this
step. Choose a new output directory for each reference run.

```sh
export GHIDRA_HOME=/Applications/ghidra_12.2_PUBLIC
export JAVA_HOME="$(/usr/libexec/java_home -v 25)"
export PATH="$JAVA_HOME/bin:$PATH"
export GHIDRA_HEADLESS_MAXMEM=2G
run=build/qa04/run
scripts=quality/corpus/ghidra
python3 "$scripts/mint_reference.py" --run "$run" --mint build/fast/mint_headless \
  --output "$run/mint-reference.json"
python3 "$scripts/reference.py" --run "$run" --home "$GHIDRA_HOME" --output "$run/ghidra"
python3 "$scripts/compare.py" --run "$run" --mint-reference "$run/mint-reference.json" \
  --ghidra "$run/ghidra" --output "$run/comparison.json"
python3 -m unittest quality.corpus.ghidra.test_mint_reference quality.corpus.ghidra.test_compare
```

Ghidra analyzes read-only copies with automatic analysis enabled. For an
installation check, `reference.py --sample` selects one image per profile
and cohort. The full comparison rejects this subset. Use a writable local
Java home directory for headless preferences, e.g. set `JAVA_TOOL_OPTIONS`
to `-Duser.home=$PWD/build/qa04/ghidra-home` before launching Ghidra.
Keep Ghidra logs, copied inputs and decompiled text in the ignored build
directory. Only the numerical comparison belongs in the evidence directory.

## What is compared

Each image gets the function used in the Mint qualification. For Android PIEs
it is the global `main` verified with LLVM nm. For standalone freestanding
images it is the helper called from the executable entry. The Ghidra script
queries the existing function at this address after analysis. The supplied
address cannot create that function. For the two raw profiles the pre-script
disassembles the declared entry point and seeds only that caller. Raw input
has no loader metadata. The script subtracts Ghidra's image base from
zero-based PIE addresses and keeps the declared addresses elsewhere.

The report binds each row to the same binary digest and focus address.
The row index refers to the exact qualification file identified by
`qualification_sha256`. Counts in each pair are in Mint, Ghidra order.

* `functions` gives the whole-image function counts for context. Handling of
  imports, thunks and external symbols differs, so counts are descriptive.
* `starts` compares sets of decoded machine instruction addresses in the
  focus function. Holes and alignment bytes are excluded.
* `edges` compares distinct non-sequential in-function transfers by source
  instruction and destination. Mint projects lifted CFG blocks onto the
  machine instructions. Ghidra supplies jump destinations via `getFlows()`.
  `listing_only_edges` records directly decoded jumps absent from the lifted
  graph. `indirect_edges` records recovered table destinations. Both stay
  visible in the raw comparison.
* `calls` compares distinct callee entry addresses. A repeated call to the
  same function counts once. The sets do not describe argument recovery.
* `identical_structure` requires exact agreement of all three address sets.
  A discrepancy stays in `differences` even after review. An unavailable
  function can never count as an exact match.
* Mint's `complete` and `partial` classify the pseudo-C contract.
  Ghidra's `decompileCompleted()` plus a nonempty C body establishes that it
  produced output. The warning flag reports literal `WARNING:` annotations
  in that output. Ghidra's analysis log may contain further DWARF warnings.

The comparison writes raw mismatches for review. A missing image, digest
mismatch, wrong address, absent result or failed Ghidra decompilation fails
the run. Structural agreement cannot establish semantic equivalence, identify
all user functions in a program or prove a particular type. Resolve disagreements
with the input bytes, source and independent disassembly. Keep semantic
fixtures separate from this static comparison.
