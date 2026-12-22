# QA-08 — Android matrix

State: blocked. Everything passes on arm64. The x86_64 library is built but was not started.

| Check | arm64-v8a, SM-T720, Android 15 | x86_64 |
| --- | --- | --- |
| APK build with NDK 28.2 | passed | passed |
| Unit tests on the JVM | 136 passed | not specific to an ABI |
| JNI contracts on the host JVM | 270 passed | not specific to an ABI |
| Instrumentation | 42 of 53 passed, 11 need the setups below | not run |
| Process death: save, 14 archive and export points, provider faults | passed | not run |
| Isolated plugins (build with `-PmintSandboxTestPlugin=true`) | 6 passed | not run |
| Navigation, source lines, layouts (`CodeNavigationDeviceTest`) | 3 passed | not run |

Not run on the tablet: the test that uses up the memory of the whole device, because other work was running there, and
the performance probe.

To unblock: an x86_64 Android device, or permission to use an emulator for the start of the x86_64 library. The user
asked not to use emulators.
