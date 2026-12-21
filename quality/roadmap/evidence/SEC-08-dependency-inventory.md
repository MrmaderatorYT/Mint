# SEC-08 · Dependency integrity

The [dependency inventory](../../../docs/production/dependency-inventory.md)
points to the pinned Gradle, Android toolchain and Maven inputs, the vendored
source trees, shipped notices and the private reporting and update process.

- `python3 tools/mint_verify_dependencies.py` passed. It verifies five source or
  build inputs and checks the Gradle 8.13 distribution pin against the wrapper
  configuration. The PR ledger level runs the verifier.
- Gradle verifies Maven artifact and metadata hashes through
  `gradle/verification-metadata.xml`. The metadata includes the three AAPT2 host
  variants, hashed from Google Maven. The strict offline archive and project
  management build passed all 35 JVM tests.
- The wrapper distribution checksum was checked against Gradle's published
  release checksum list. The Wrapper JAR has its own verified checksum.

The configured Android SDK and NDK supply their platform libraries. Linux and
Windows AAPT2 artifacts were checked against the downloaded Google Maven files.
The Android build ran on macOS. Signing material stays in private storage.
