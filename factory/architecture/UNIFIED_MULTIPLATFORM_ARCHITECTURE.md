# Lume Unified Multiplatform Architecture

## Goal

One product definition and one coordinated engineering project generate multiple platform deliverables. "Unified" means shared requirements, domain rules, data contracts, service contracts, design tokens, localization, test scenarios and release traceability. It does not mean one binary, one UI toolkit, or identical device capabilities everywhere.

## Architecture layers

1. **Product specification** — canonical features, user stories, acceptance criteria, privacy requirements and capability declarations.
2. **Shared domain core** — platform-neutral business rules, validation, state machines, models and use cases. Modules expose versioned contracts and must not import platform UI/OS APIs.
3. **Shared services and data** — versioned API schemas, synchronization rules, offline behavior, persistence contracts and conflict handling. Local-first operation is supported where the product requires it.
4. **Platform adapters** — explicit implementations for notifications, files, background work, sensors, Bluetooth, widgets, permissions, billing and lifecycle. Every adapter declares capabilities and fallback behavior.
5. **Platform experience** — native navigation, accessibility, input, screen sizes and interaction conventions. Desktop keyboard/mouse, mobile touch, wearable glance/gesture, TV remote/focus and band constraints are separate UX profiles.
6. **Build/package targets** — independent package, toolchain, signing identity, permissions, version floor and distribution policy per platform.
7. **Unified quality gate** — shared contract tests plus target-specific static checks, builds, runtime/device tests, accessibility, security, privacy, SBOM and evidence.

## Source-of-truth and project layout

```text
product/
  spec/                 canonical requirements and acceptance criteria
  design-tokens/        semantic colors, typography, spacing, motion
  contracts/            versioned API and data schemas
  localization/         shared translation source
  core/                 platform-neutral domain modules
  services/             sync, storage and service interfaces
  adapters/
    android/
    ios/
    windows/
    macos/
    linux/
    wear-os/
    watchos/
    garmin/
    smart-band/
    android-tv/
    tizen-tv/
    webos-tv/
    roku/
  apps/                 platform shells and entry points
  tests/
    contracts/
    shared-core/
    platform/
    end-to-end/
  build/                target build definitions and package metadata
  evidence/             per-target reports and hashes
```

This is a logical layout; generators may map it to native repositories or workspaces where toolchains require separate projects. All generated workspaces remain linked to the same project ID, spec revision and contract versions.

## Stack selection policy

Do not force one framework onto every target. Select a stack per capability and target, then enforce shared contracts:
- Kotlin Multiplatform: strong candidate for Kotlin domain/data sharing across Android, iOS and desktop; native UI adapters remain available.
- Flutter: candidate for shared touch-oriented UI across Android, iOS, desktop and web where supported; not a universal wearable, smart-band or TV solution.
- Web standards: useful for browser and selected TV web runtimes, subject to each vendor's engine/API limits.
- Native SDKs: required where vendor APIs, store policy, watch complications, TV remote focus, sensors or band deployment demand them.
- A mixed architecture is allowed and expected. Framework choice is an architecture decision record, not a global mandate.

## Capability negotiation

Every target declares required and optional capabilities. The platform adapter reports supported, degraded or unavailable. Required capability missing = target BLOCKED or UNSUPPORTED; optional capability missing = documented fallback. Never silently fake sensor, notification, background, Bluetooth or wearable functionality.

## Change propagation

A product feature change updates the canonical spec first. The planner maps affected shared modules, contracts, adapters, UI shells and tests. Contract changes are versioned; compatibility checks run against all active target profiles. A target may be blocked without blocking unrelated targets, but the unified project report must show the gap.

## Quality and release gates

- Shared core and contract tests run once per compatible toolchain.
- Every target has independent SDK/toolchain, package, build, runtime and device evidence.
- Cross-target contract tests verify equivalent business behavior.
- UI tests verify platform-specific UX rather than pixel-identical screens.
- SBOM, dependency licenses, privacy and security are reported per deliverable and for the aggregate project.
- A failed target does not get marked green because another target passed.
- Build artifacts, signing materials, app IDs and release channels remain isolated per target.
- Draft PRs only. No automatic production signing, store submission, publication or merge.

## Current implementation status

This document defines the architecture contract. It does not claim that all adapters, generators, runners, SDKs or device labs exist yet. The current controller and project manifest are still Android-oriented; migration to unified manifests must be incremental and backward-compatible.
