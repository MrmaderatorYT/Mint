# Mint bug report · 0.8 Preview (8)

Every field below comes from the bundle. Fill the *Narrative* block; nothing else has
to be typed from memory and the analysed file does not need to be attached.

## Identity

- App version: `0.8 Preview` (`versionCode 8`), package `com.ccs.mint`
- Engine identity: `ce49613417f52109a67a2a64523c965bbc1b2e10fafa135a849106bb424541f9`
- Engine identity recipe: sha256 over app/src/main/cpp/mint and third_party/capstone
- Source revision: `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` (`master`, 476 changed path(s))
- Built engine header: `72f37f8a2b652691e9e0062b60274bb0d719410915fbc236da997aa905e5e1f0`

## Device and host

| Fact | Value |
| --- | --- |
| device.model | `Pixel-7a` |
| device.sdk | `34` |
| device.abi | `arm64-v8a` |
| device.android_release | `14` |
| device.install_source | `sideload` |
| device.app_version_name | `0.8` |
| host.system | `Darwin` |
| host.release | `24.6.0` |
| host.machine | `arm64` |
| host.python | `3.15.2` |
| host.cpu_count | `8` |
| host.cwd | `<repo>` |

## Toolchains

| Tool | Version |
| --- | --- |
| python3 | Python 3.15.2 |
| git | git version 2.39.5 (Apple Git-154) |
| cmake | cmake version 4.4.4 |
| ninja | **absent** |
| clang | Homebrew clang version 23.1.7 |
| clang++ | Homebrew clang version 23.1.7 |
| java | openjdk 17.0.20.1 2026-08-18 |
| adb | Android Debug Bridge version 1.0.41 |
| llvm-symbolizer | llvm-symbolizer |

## Input under test

- `libmintdemo.so` · 6112 bytes · `elf` · sha256 `aa81b7b185c8eb0492293abf0297141ee5fc780ad8c5f2971e05d7ecc5ef69dd`
- The bytes are not in this bundle; the digest identifies them.

## What was opted in

The default bundle is structural only. Each line below is a flag that was
given; anything not listed left nothing behind.

- `--input` — the analysed file's basename, size, SHA-256 and container label — never its bytes
- `--log` — the redacted tail of one log, at most --window lines and --max-bytes bytes
- `--settings` — scalar workspace settings, redacted
- `--device` — one device fact you type as KEY=VALUE

## Settings

```json
{
  "debugger": {
    "backend": "rsp",
    "port": 1234
  },
  "interpreterEnabled": false,
  "lastImportDirectory": "<abs>/private-samples",
  "listingPage": 512,
  "listingWidth": 24,
  "theme": "dark"
}
```

## Environment (not asked for: --environment)

No variable was recorded.

## Narrative (fill in)

- **Expected:**
- **Observed:**
- **Steps:** 1.
- **Address / function:**
- **Repeatable:** always / sometimes / once

## Last 10 log line(s)

0 earlier line(s) and 0 byte(s) over the cap dropped; 561 byte(s) kept; 3 path and 2 token redaction(s) applied.

```text
MintCore: mintcore/1 capstone/5.0.3 arm64:yes x86:yes
MintCore: open begin path=<abs>/libvendor.so size=1284096
MintCore: loader: ELF64 AArch64, 41 sections, entry 0x0
MintCore: discovery: mode=full budget=4000000 steps
MintCore: decompile 0x1a4c: partial (unresolved indirect transfer)
MintCore: warning: DWARF sidecar missing for <abs>/libmintdemo.so
MintCore: reanalyze 0x1a4c: status=partial cache=restored
MintCore: crash: signal 11 at 0x1a50, coming from <abs>/libvendor.so
MintCore: support request token Bearer <token>
MintCore: reporter contact <email>
```

## Not in this bundle

- the analysed file's bytes or any other binary content
- project contents, Program files, derived caches, annotations and comments
- user notes, unless --notes was given (then notes.md is a separate file)
- absolute paths outside the <repo>, <home> and <tmp> markers
- environment variables, unless --environment or --env asked for them
- tokens and e-mail addresses found in the log, notes or settings

Schema 2, generated 2026-12-14T19:48:05Z.
