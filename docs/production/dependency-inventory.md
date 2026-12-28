# Dependency inventory and security updates

Mint's pinned inputs are recorded in [the checksum inventory](../../quality/dependencies.json) and [the Gradle version catalog](../../gradle/libs.versions.toml). The catalog includes the Android Gradle plugin, AndroidX, Material and the host and device test dependencies. Android SDK API 36 is selected in [app/build.gradle](../../app/build.gradle). The catalog pins NDK r28c and CMake. Android links its platform log, Android and zlib libraries, and host builds link system zlib. These platform libraries inherit updates from the respective SDK or operating system.

Capstone and Lua are bundled source with licenses in the [notices shipped in the app](../../app/src/main/res/raw/third_party_licenses.txt). Capstone's digest identifies Mint's actual vendored tree, including local changes. Directory hashes cover each visible relative path and its content digest in sorted path order. Gradle Wrapper enforces the distribution SHA-256 from the [Gradle release checksum list](https://gradle.org/release-checksums/). The verifier also checks the repository's actual Wrapper JAR.

Gradle verifies downloaded Maven artifacts and metadata using [the committed SHA-256 list](../../gradle/verification-metadata.xml). The list includes AAPT2 for macOS, Linux and Windows. Android SDK and NDK packages resolve through the SDK manager at the selected versions.

## Updating a dependency

1. Record affected versions, platforms and user-facing impact. Review upstream release instructions, security advisories and license changes. Confirm the upstream digest or signature when one is published before accepting the new source or binary.
2. Update the version or vendored source and the app notices together. For a Maven update, generate the entries with `./gradlew --write-verification-metadata sha256 :app:assembleDebug :app:assembleDebugAndroidTest :app:testDebugUnitTest :app:assembleRelease :app:bundleRelease`. The release tasks belong to it, because only they load lint. Compare each new file with the checksum that its repository publishes. Review checksum changes against the intended downloads and compare the dependency graph before accepting new transitive artifacts. Include all host variants of native tools and update the checksum inventory.
3. Run `python3 tools/mint_verify_dependencies.py`, the PR quality profile and the relevant parser, ABI or Android regression suite. A release build requires the release quality profile on the exact candidate. Record dependency versions and artifact hashes with the release.
4. Keep signing credentials in the configured private key store outside Git. For security reports, use the private contact and handling process in [Reporting a security issue](bug-reports.md#7-security-reports-private-path).
