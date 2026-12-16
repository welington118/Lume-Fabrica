# Commercial OS and version coverage policy

Updated: 2026-12-12

## Goal

The Lume App Factory should discover and target the broadest practical range of operating systems and commercially deployed versions across desktop, mobile, wearable, smart-band, television and streaming-device markets.

"All versions sold in the market" is a coverage objective, not a blanket compatibility promise. A version becomes supported only when the vendor still exposes a usable SDK/toolchain and the factory has evidence appropriate to the declared support level.

## Version lanes

1. Current stable: latest generally available OS/SDK version.
2. Previous supported: earlier versions still supported by the platform vendor or required by the product.
3. Legacy deployed: older versions still present in the installed base; opt-in per product, with a documented compatibility profile.
4. Preview: beta/developer releases, isolated from stable release gates.

For every discovered version, record vendor, OS family, marketing version, API/SDK level, release channel, lifecycle status, minimum toolchain, CPU architectures, supported device models, package format, distribution restrictions, source URL, last checked date and validation evidence.

## Support levels

- BUILD_AND_RUNTIME_TESTED: build and runtime evidence on a declared emulator/device.
- BUILD_TESTED: reproducible build, runtime not yet tested.
- STATIC_ONLY: manifest/source/configuration checks only.
- COMPANION_OR_WEB_ONLY: vendor does not expose an installable app route; only an authorized companion or web integration is supported.
- BLOCKED_NO_SDK / BLOCKED_NO_DEVICE: cannot validate due to missing official toolchain or device.
- UNSUPPORTED: no legal/technical deployment path or required capability.

## Product matrix requirements

Each app must declare:
- minimum and maximum OS/API versions;
- explicitly supported versions, not a vague "all versions";
- device models and CPU architectures;
- required APIs, sensors, connectivity and permissions;
- package format and official distribution path;
- compatibility test cases and known exclusions.

## Vendor-specific caution

- Android OEM skins are tracked as device variants, not separate Android SDKs; test vendor behavior separately.
- Apple platforms require the matching Xcode/SDK and eligible macOS infrastructure.
- Samsung Tizen TV, LG webOS TV, Android/Google TV, tvOS, Fire TV, Roku, VIDAA and other TV platforms are independent targets.
- Wear OS, watchOS, Garmin, Zepp, Fitbit and Huawei wearable platforms are independent targets.
- Smart bands are not assumed to accept third-party installable applications. Require official public SDK and documented deployment for each exact model; otherwise classify as companion/API-only.

## Refresh and governance

Refresh the official version catalog at least monthly and when vendors announce a stable release, end-of-support date or SDK/toolchain change. Record source links and dates. Never silently drop a supported legacy version. Any change to a product's minimum supported OS requires a documented impact review.

## Evidence gate

No support claim may be promoted without evidence. A missing runner, simulator, SDK, entitlement, store approval or physical device is BLOCKED, never PASSED. Static checks do not prove runtime compatibility.
