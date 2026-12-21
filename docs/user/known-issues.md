# Known issues

The engineering register is [docs/production/known-issues.md](../production/known-issues.md).
This page restates it for users: what each open finding means in the workspace,
how to work around it, and which gaps are not defects but unfinished
qualification.

Status of this page: `restated from the register at commit 4dcfdf3`. Nothing
here was newly reproduced except where it says so.

Open findings on this revision: **one** (BLK-07). The 0.6-era findings BLK-01 to
BLK-04 and BLK-06 are fixed in the development tree. BLK-05 was a build-procedure
defect; the 0.8 artifact no longer shows it, but no pipeline guard was verified.

## Open

### BLK-07 — slow reopen of large ELF64/x86-64 programs

Reopening an unchanged large x86-64 library can reject the derived snapshot
(`cached switch cases need further discovery`) and run full discovery: about
13 s median on a Pixel 7a for the NDK `libc++_shared.so`. Fresh and reopened
analysis produce identical output, so the cost is time, not correctness.

*Workaround:* keep the project open; or accept the wait on reopen. A slow reopen
is not a sign that edits were lost — check the Log for the fallback line.

## Fixed since 0.6, keep in mind on older builds

| ID | Effect on old builds | Now |
| --- | --- | --- |
| BLK-01 | A decompile of a missing address printed `error` but the process exited 0 and batch recorded `ok`. | Exit 1, `status: failed`, `analysis_status: error`. Verified here: see [Unknown and fallback behaviour](unknown-and-fallback.md#a-wrong-address). |
| BLK-02 | The AArch64 sanitized probe's own origin tally overran an array (harness, not product). | Tally covers every origin. |
| BLK-03 | `PlatformJniProbe` failed on permitted loopback because of a stale feature-list expectation. | Fixture validates current negotiation; full JNI suite passes. |
| BLK-04 | Default corpus build could not generate the big-endian fixture with stock NDK `llvm-objcopy`. | Reproducible recipe; four sanitized big-endian suites. |
| BLK-05 | The 0.6 APK/AAB embedded a different revision than the tag. | Build after commit. Checked here: the local `Mint-0.8-Preview-Pixel.apk` embeds `4dcfdf3…`, which is the `0.8-preview` commit. A pipeline rejection rule is still not verified. |
| BLK-06 | PE32+ ARM64 was documented as if Windows64 prototype storage worked for it. | PE32+ AArch64 loads; the Windows ARM64 ABI is explicitly unsupported (see the [matrix page](support-matrix.md#what-is-experimental)). |

## Gaps, not defects

These leave 1.0 gates open and will show up as "works, but unproven":

- **Cancellation outcomes** are not uniform across every entry point. A cancelled
  decompile is distinct; cancellation inside export and automation still lacks a
  verified result/reason with no partial commit.
- **Migration** is verified only for a single local 0.3 → 0.6 in-place update.
  Older Programs, each supported upgrade channel, and archive restore on every
  channel are unqualified. Back up before upgrading.
- **Device acceptance** has no current run: no attached device on the baseline.
  Prior Pixel evidence is narrow; there is no x86-64 Android smoke. Treat the
  device UI as preview.
- **Fuzzing** is a bounded ELF mutation smoke, not the required named parser and
  stateful campaigns.

## Platform limits that are not issues

Read these as design boundaries, not bugs to file:

- DEX/APK is a legacy, read-mostly path: no interpreter, typed ABI, assembler,
  patch export or debugger.
- Mach-O has no dSYM binding; external debug readers take ELF or PE-bound PDB.
- `aapcs32-vfp`, RISC-V E/Q storage and the Windows ARM64 ABI are unsupported
  operations, not partially working ones.
- The interpreter exists only in the host harness; there is no workspace or
  headless interpreter command.
- Trusted plugins are unrestricted native code and can crash the app.

## Reporting a problem

Include: app version, engine identity (the Log's first lines), device and Android
version, the exact steps, the input's format/ISA, and the failing address. A
short, disassembly-only excerpt or a JSON export is usually enough; the binary
itself is often private and cannot always be shared round the whole team.

Ship the project backup only when someone needs the state, and remember the
archive carries the original binary.

Security-relevant reports go to the same tracker for now
(`github.com/MrmaderatorYT/Mint`); mark them "security" in the title and avoid
attaching the binary. A separate private channel is not configured in this tree.
