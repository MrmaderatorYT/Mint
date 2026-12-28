# Tutorials

Three short exercises on the bundled `app/src/main/assets/libmintdemo.so`
(ELF64, AArch64, little-endian). Each states what you should see, including the
fallback you should *not* be surprised by.

Status of this page: `mixed`. The host commands and outputs are `verified here`;
Android UI steps are `documented, unverified here`.

The steps name the views and actions of **Mint tabs**, the default look of the
workspace, and in brackets those of the **Ghidra-style windows**.
[Coming from Ghidra](from-ghidra.md) has a first exercise for that look.

## Tutorial 1 — read a small function without fooling yourself

Goal: read one function, note what is proven and what is not.

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so functions
0x4760	__on_dlclose	initializer	proven
0x4770	__emutls_unregister_key	symbol	proven
0x4778	__on_dlclose_late	initializer	proven
...
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so ir 0x4760
__on_dlclose  (4 machine insns -> 2 ir ops)
  block 0 [0x4760..0x4770)
   0x4768:
    x0 = copy 0x8920:8
   0x476c:
    branch 0x48e0:8
```

Checklist:

1. The `initializer` origin says this is an init-array root, not a symbol.
2. `proven` is entry evidence, not a claim that the body is complete.
3. The branch to `0x48e0` leaves the function; `decompile 0x4760` says
   `partial` for exactly that reason. That is the intended behaviour, not a bug.
4. In the workspace, the same body appears under Disasm, IR, Pseudo-C and CFG
   with one shared selection (Listing, IR, Decompile and Function Graph).

## Tutorial 2 — make an edit that survives

Goal: a comment, a type and a patch, all persisted in a project.

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so --project t2.mint --allow-edits edit 0x4760 comment "init hook"
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so --project t2.mint --allow-edits type 'Mask=packed{u8:a;u8:b}'
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so --project t2.mint --allow-edits asm-preview 0x4760 'add x2, x1, x0'
22 00 00 8b
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so --project t2.mint --allow-edits asm 0x4760 'add x2, x1, x0'
```

Reopen with the same `--project` and the comment, the type and the bytes are all
still there. `undo` reverts the last edit; `redo` restores it. `reanalyze` runs
full discovery and keeps all of it.

Two mistakes worth making on purpose:

- `edit 0x8b00 patch 1f 20 03 d5` fails: that address is in the zero-fill tail.
  Patch a file-backed address instead.
- `asm 0x4760 'add mips, x0, x1'` fails: there is no `mips` register on AArch64.

In the workspace the same flow is long-press → rename/comment/define type →
**Assemble patch** → preview → apply (long-press → **Edit Label…**,
**Set Comment…** or **Choose Data Type…** → **Patch Instruction…** → preview →
apply). Undo is in **Workspace tools → Edit** (menu **Edit**, or `Ctrl+Z`).

## Tutorial 3 — back up, export, and tell them apart

Goal: see why the two files differ.

```console
$ ./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so --project t2.mint --allow-edits export-patched out.so
$ ls -l t2.mint out.so
```

- `out.so` is a patched copy of the binary: original container plus your patched
  bytes. No names, no types, no patch list.
- `t2.mint` is the overlay: everything you decided.

On the device Mint keeps both in the project file `Documents/Mint/<name>.mintproj`,
together with the finished analysis; see [Projects and their files](projects.md).
**Back up complete project** (**File → Archive Current Project…**) writes a
`.mintproj` without the analysis to a place that you choose: the original input
plus `t2.mint`, checksums and optional debug sidecar. Restore it and you get a new
independent project — never an overwrite of the current one.

Break it on purpose: restore a truncated archive. It is rejected before anything
is published; the current project is intact.

## Tutorial 4 — automate a folder

Goal: run one read-only command over several inputs.

```bash
python3 tools/mint_batch.py app/src/main/assets/libmintdemo.so \
  --tool ./build/hosttest/mint_headless --output batch --command functions
python3 -c "import json;print(json.load(open('batch/report.json'))['results'][0]['status'])"
```

Expect `ok`, one report row and one artifact. Point it at the debug APK
(`app/build/intermediates/apk/androidTest/debug/app-debug-androidTest.apk`) with
`--command json` and the row is still `ok` — the DEX path prints a JSON error
object and a non-zero exit, and the runner records that per job.

Next steps: [Unknown and fallback behaviour](unknown-and-fallback.md) to read
statuses properly, [Headless and SDK contracts](headless-and-sdk.md) for the
full grammar and exit-code semantics.
