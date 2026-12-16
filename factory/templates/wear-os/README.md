# Wear OS starter

Native smartwatch starter using Kotlin, Jetpack Compose for Wear OS and Wear Compose Material 3.

## Toolchain baseline (reviewed 2026-12-12)

- Android Gradle Plugin: 9.4.0; Gradle wrapper target: 9.6.0; JDK: 17.
- Compile SDK: 37; minimum SDK: 30 (verify against the exact Wear OS device matrix).
- Wear Compose Material 3: 1.7.2 stable.
- Compose BOM: 2026.09.00; Compose compiler plugin: 2.4.10.
- Kotlin is provided by AGP built-in Kotlin; do not add the legacy `org.jetbrains.kotlin.android` plugin.

These are a pinned starter baseline, **not build-certified** and not proof of a successful build. Re-check official compatibility before upgrading. Generate and commit the Gradle wrapper using the approved Gradle distribution in a controlled build environment.

## UX and quality gates

Design for round and rectangular screens, glanceable tasks, large touch targets, rotary input where relevant, swipe navigation, accessibility, low battery use and offline behavior. Add real rotary-input handling and device-specific layouts before product release. Test on a Wear OS emulator and each declared physical watch.

No production signing, store upload or real-device validation is included in this scaffold.
