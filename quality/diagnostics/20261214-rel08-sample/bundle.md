# Mint bug report · 0.8 Preview (8)

Every field below comes from the bundle. Fill the *Narrative* block; nothing else has
to be typed from memory and the analysed file does not need to be attached.

## Identity

- App version: `0.8 Preview` (`versionCode 8`), package `com.ccs.mint`
- Engine identity: `1975244b89937b29d4bbd0647490e259a45fa355079c4bbf83b62afc8e439c7c`
- Engine identity recipe: sha256 over app/src/main/cpp/mint and third_party/capstone
- Source revision: `4dcfdf3e5cbe1fa3a12b7276c6ee3b80af80d3e0` (`master`, 5978 changed path(s))
- Built engine header: `52ad732993ea95bf3779581f93dbffa3a8970aaf72add44a5ff0e5125c763d5d`

## Device and host

| Fact | Value |
| --- | --- |
| device.model | `Pixel-7a` |
| device.sdk | `34` |
| device.abi | `arm64-v8a` |
| device.android_release | `14` |
| device.app_version_name | `0.8 Preview` |
| device.install_source | `sideload` |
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

## Environment

No sanitizer-relevant variable was set.

## Narrative (fill in)

- **Expected:**
- **Observed:**
- **Steps:** 1.
- **Address / function:**
- **Repeatable:** always / sometimes / once

## Last 10 log line(s)

0 earlier line(s) dropped; 3 path and 2 token redaction(s) applied.

```text
MintCore: mintcore/1 capstone/5.0.3 arm64:yes x86:yes
MintCore: open begin path=<abs>/libvendor.so size=1284096
MintCore: loader: ELF64 AArch64, 41 sections, entry 0x0
MintCore: discovery: mode=full budget=4000000 steps
MintCore: decompile 0x1a4c: partial (unresolved indirect transfer)
MintCore: warning: DWARF sidecar missing for <repo>/app/src/main/assets/libmintdemo.so
MintCore: reanalyze 0x1a4c: status=partial cache=restored
MintCore: crash: signal 11 at 0x1a50, coming from <abs>/libvendor.so
MintCore: support request token Bearer <token>
MintCore: reporter contact <email>
```

## Not in this bundle

- the analysed file's bytes
- project contents, Program files and derived caches
- absolute paths outside the <repo>, <home> and <tmp> markers
- environment variables outside the allowlist
- tokens and e-mail addresses found in the log

Schema 1, generated 2026-12-14T01:57:15Z.
