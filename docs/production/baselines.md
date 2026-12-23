# Baselines

`quality/baselines` stores what Mint produced when somebody last looked at it. `tools/mint_baseline.py check`
measures again and fails on any difference.

| Part | What is stored |
| --- | --- |
| Coverage | For 13 binaries of seven instruction sets: functions, incomplete ones, and for up to 60 decompiled functions the status, lines, `goto` and casts |
| Cost | Instructions and peak memory for the six upstream libraries, per host system |
| Reviewed pseudo-C | Twelve functions on AArch64 and x86-64, as full text |

Instructions stand for time: they stay within 5% while other programs run. Peak memory is measured with fixed
settings of the macOS allocator, because a busy machine otherwise doubles it. Equal runs still differ by up to 13%,
so 30% is allowed.

## Changing a baseline

```bash
python3 tools/mint_baseline.py update build/fast/mint_headless cc "$NDK_CLANG" build/fast/corpus --cost --reason "why" --reviewed-by "who"
```

`update` first compiles the recovered C of the whole semantic fixture and runs it beside the source. If one
function differs, nothing is stored, so a new text cannot hide a wrong result. The reason, the reviewer and every
value that became worse are added to `changes` in `quality/baselines/host.json`. Read the text difference in
Git before you name a reviewer.

## Limits

The test `quality_baseline` exists only in a build without sanitizers. A host system without stored cost skips
that part and says so. The binaries are identified by digest: another NDK needs an update. Device time and memory
are in `quality/performance`.
