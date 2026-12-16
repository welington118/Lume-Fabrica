# Open-source and perpetual-rights policy

## What "vitalício" can and cannot mean

The factory will prefer established open-source licenses that grant broad, ongoing rights to use, study, modify and redistribute the version received, subject to the license conditions. It cannot promise that an upstream maintainer will never change the license of future releases, that a service will remain online forever, or that every asset has the same license.

For every adopted component, preserve the exact source commit/release, license text, copyright notices, source archive and SHA-256 checksums. A later upstream license change must not silently change the license metadata of the already pinned version. Re-check the license of every upgrade.

## Preferred reusable-tooling licenses

Prefer permissive, OSI-approved licenses where technically suitable: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD and Zlib. Apache-2.0 includes express patent terms; MIT/BSD/ISC have different notice and warranty terms. This preference is not a legal compatibility determination.

Copyleft licenses (GPL, LGPL, AGPL, MPL, EPL and others) are not automatically bad or prohibited. They require compatibility review for the exact linking, distribution, modification and network-use model. Non-commercial, source-available, field-of-use, evaluation-only and custom restrictive licenses are not treated as open source for automatic adoption.

## Mandatory provenance for each dependency/tool/asset

- canonical upstream project and source repository URL;
- exact release tag and immutable commit SHA (or immutable source archive digest);
- SPDX license identifier and the actual LICENSE/COPYING text or canonical SPDX reference;
- copyright and NOTICE files;
- dependency relationship and intended use (build, test, runtime, asset, font, icon);
- transitive dependency inventory and SBOM;
- last verification date and evidence URL;
- security status, maintenance status and known platform restrictions.

Missing/ambiguous license, missing source provenance, mutable-only version reference, or unclear redistribution rights means BLOCKED_LICENSE_REVIEW. Never infer a license from a repository badge, package registry, README claim or "free" label alone.

## Automated review stack

Use SPDX identifiers and CycloneDX/SPDX SBOMs. Evaluate OSS Review Toolkit (ORT) for package-manager analysis, source downloads, license scanning and policy evaluation. Keep the tool itself pinned and scan its own dependencies. F-Droid policy is an additional Android-specific check: FLOSS toolchain, source buildability, dependency provenance, privacy/anti-feature review and reproducible-build evidence. F-Droid acceptance is not guaranteed by merely passing local checks.

## Sources to monitor

- SPDX License List: https://spdx.org/licenses/
- OSI approved licenses: https://opensource.org/licenses
- F-Droid Inclusion Policy: https://f-droid.org/docs/Inclusion_Policy/
- F-Droid Reproducible Builds: https://f-droid.org/docs/Reproducible_Builds/
- OSS Review Toolkit: https://github.com/oss-review-toolkit/ort

This policy is engineering guidance, not legal advice. Ambiguous compatibility, trademarks, fonts, icons, datasets, media and patent terms require specialist review before adoption.
