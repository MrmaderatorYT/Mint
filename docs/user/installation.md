# Installation and prerequisites

Mint is an Android application. It runs analysis on the device; it is not a
desktop application and needs no server, account or network connection for
normal work. A host build of the engine exists for testing and automation and is
covered separately in [Headless and SDK contracts](headless-and-sdk.md).

Status of this page: `documented, unverified here`. No Android device was
attached while it was written; the Android steps come from the repository build
configuration and the acceptance-journey inventory. The host build commands are
the ones in the [README](../../README.md).

## What you need

| Item | Requirement | Why |
| --- | --- | --- |
| Device or emulator | Android 8.0 / API 26 or newer | Declared minimum. Target API is 36. |
| Storage | Room for two copies of the input, the edits and the analysis | Every import is copied into app-private storage, and the project file in `Documents/Mint` holds it too. |
| Host, only to build | JDK 17, Android SDK 36, Android NDK `28.2.13676358`, CMake `3.22.1` | Declared by the Gradle build; Gradle 8.13 and AGP 8.11.1 are used through the wrapper. |

Native code is built for the Android host ABIs `arm64-v8a` and `x86_64`. That is
the application ABI, not the analyzed input architecture. Input analysis covers
AArch64, ARM, Thumb, x86-32, x86-64, RISC-V32 and RISC-V64 — see
[the support matrix page](support-matrix.md).

## Install a build

There is no published stable channel yet; Mint is a preview (`0.11 Preview`,
version code 11). Take the artifact you were given and install it explicitly.

From source, with a device attached and the SDK/NDK/CMake components installed:

```bash
./gradlew :app:installDebug
```

`connectedDebugAndroidTest` installs the test APK as well. `gradle.properties`
disables the automatic uninstall of incompatible versions so a test run does not
remove private projects. Do not override those settings on a device that holds
user data.

For a disk-constrained machine, `-PmintCompactDebug=true` keeps a debug build
small by dropping full native debug records. It does not change analysis
behaviour.

### Release artifacts

`./gradlew assembleUnsignedRelease` produces a minified, deliberately unsigned
APK that is useful for size and behaviour checks but not publishable.
`assembleRelease` and `bundleRelease` fail early when signing is not configured,
so an unsigned file cannot silently pass as a release.

Signing is read from `signing.properties` (or the matching environment
variables). The checked-in file points at a machine-local keystore path, so a
different machine must override `MINT_KEYSTORE_PATH` and the password/alias
variables rather than trusting the file.

## Where Mint keeps data

| Path | Content |
| --- | --- |
| `Documents/Mint/<name>.mintproj` | The file of a project, for you to copy and share: the binary, your edits and the analysis. See [Projects and their files](projects.md). |
| `files/projects/<sha256>/input.bin` | The imported copy of your binary. The source file is never modified. |
| `files/projects/<sha256>/program.mint` | Your versioned overlay: names, comments, bookmarks, code/data decisions, types, patches, prototypes, local bindings. |
| `files/projects/<sha256>/program.mint.analysis` | Derived, checksummed analysis snapshot. Safe to lose; it is rebuilt. |

The paths that start with `files/` are app-private storage. Uninstalling the
application removes them. The files in `Documents/Mint` stay, but Android does not
show them to a newly installed Mint by itself: open them with **Open file**. Look
at the list before you uninstall Mint or change the signing identity. A project
marked **no file yet** is only in the private storage.

## Upgrading

Overlay files carry a version field. This build writes `MINTPR04` and upgrades
`MINTPR01`–`MINTPR03` to it when the project is opened. An older app rejects a
newer overlay with a message instead of rewriting it, so upgrade forward only.

Upgrades need the same signing certificate as the installed app. A locally
debug-signed install and a differently signed build are separate applications
unless you uninstall one; see [Backup and recovery](backup-and-recovery.md) for
carrying projects across that boundary.

## Build the host tools

The engine, `mint_headless`, the batch runner and the test suites build on
macOS or Linux without a device:

```bash
cmake -S app/hosttest -B build/hosttest -DCMAKE_BUILD_TYPE=Debug
cmake --build build/hosttest --parallel
```

`app/hosttest/run.sh all` wraps the same build with ASan/UBSan and runs the
suite on macOS. Later pages assume `build/hosttest/mint_headless`.

## Verify the install

On the device, open Mint, choose **New project**, pick the bundled
`libmintdemo.so` (`app/src/main/assets/libmintdemo.so`) and confirm that the
Functions, Disasm and Pseudo-C panes show content (Symbol Tree, Listing and
Decompile in the [Ghidra-style windows](from-ghidra.md)). On the host:

```bash
./build/hosttest/mint_headless app/src/main/assets/libmintdemo.so summary
```

A correct build prints a format summary and block list. See
[Quick start](quick-start.md) for the readable walkthrough of both paths.
