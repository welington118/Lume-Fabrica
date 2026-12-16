# Android TV / Google TV starter

Native TV starter using Kotlin and Compose for TV Material 3.

## Toolchain baseline (reviewed 2026-12-12)

- Android Gradle Plugin: 9.4.0; Gradle wrapper target: 9.6.0; JDK: 17.
- Compile SDK: 37; minimum SDK: 21 (confirm against target TV OS/device policy).
- Compose BOM: 2026.09.00; Compose for TV Material: 1.1.0; TV Foundation: 1.0.0.
- Compose compiler plugin: 2.4.10; Kotlin supplied by AGP built-in Kotlin.

Versions are pinned for reproducibility, not build-certified. Check official compatibility and TV quality requirements before release. Generate and commit the Gradle wrapper in a controlled build environment.

## UX and quality gates

All primary flows must work with a D-pad/remote from a couch distance. Define deterministic focus order, visible focused states, back behavior, readable typography, safe margins and accessibility. Do not reuse phone layouts. Validate on Android TV emulator and each declared physical TV/device.

Production signing, store upload and runtime/device validation are not included in this scaffold.
