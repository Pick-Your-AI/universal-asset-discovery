# E18-WP09 Software Identity Verification Fixtures (`UAD-E18-WP09-T01`, #1351)

Offline, synthetic-only fixtures for verifying software identity by product,
edition, version, build, platform, and package coordinate with independently
tracked licensing and explicit package-vs-install separation (`UAD-E18-WP09-T01-ST01`,
#1373).

## Contents

- `e18-wp09-software-identity-fixtures.json`:
  - `catalog_model`: relational `software_catalog` dataset validated against
    `schemas/software-catalog/universal-software-catalog-model/contract.json`.
  - `editions_and_builds`: multi-edition, multi-build, rename-history, and
    licensing/platform-compatibility cases (`SoftwareEditionsStore`,
    `SoftwareVersionMatcher`, `LicensingStore`, `CompatibilityStore`).
  - `matching_matrix`: cross-platform (`linux`/`deb`, `windows`/`msi`, `macos`/`brew`),
    SemVer prerelease & build metadata, missing version, package-manager aliases,
    stable ambiguity reasons, and explicit unsupported-input records.
  - `package_vs_install_st01`: one canonical package SKU installed on two
    synthetic devices in `user_data` with distinct collection evidence and no
    inferred license entitlement.

## Constraints

- 100% synthetic data (`synthetic_only: true`, `contains_real_pii_or_serials: false`).
- Zero live network access, zero physical serials, zero real tenant/device data.
- `user_data` installations stay separated from `software_catalog` product/package records.
- Passive discovery only (`passive_discovery_only: true`, `compute_opt_in_granted: false`).
