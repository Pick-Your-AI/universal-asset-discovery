# E15-08 Synthetic Software Version Comparison Fixtures (`UAD-E15-WP08-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP08-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP08-T01-ST01.md) (#1123),
supporting [UAD-E15-WP08-T01](../../../../../../prompts/work-items/UAD-E15-WP08-T01.md) (#1093)
and enforcing `docs/architecture/contracts/e15-08-software-compare.md` against:

- `apps/dashboard/software/compare/e15_wp08_compare_software_releases_on_verified_evidence_a_model.py`
- `apps/dashboard/software/compare/e15_wp08_compare_software_releases_on_verified_evidence_a_routes.py`
- `apps/dashboard/software/compare/fixtures.json`
- `services/api/catalog/software/fixtures.json`

## Files

- `cases.json`: Synthetic-only golden comparison scenarios, URL-safe shared-plane
  routes, query-state cases, boundary states, and WCAG 2.2 AA / catalog-only
  assertions covering:
  - **Synthetic prerelease comparisons**: SemVer prerelease vs stable
    (`2.1.0-rc.1` vs `2.1.0`), SemVer numeric vs lexical prerelease ordering
    (`2.1.0-alpha.2` vs `2.1.0-alpha.10`), SemVer build metadata equivalence with
    `raw_differs: true` (`2.1.0+build.1` vs `2.1.0+build.2`), and PEP 440
    `.dev` / `a` / `rc` / `.post` / `+local` ordering (`2.1.0.dev1` vs `2.1.0a1`
    and `2.1.0rc1` vs `2.1.0.post1+synthetic.1`).
  - **Synthetic distro version comparisons**: Debian epochs and tilde
    prereleases (`1:1.2.3-1` vs `2.0.0-1` where epoch wins, and `1:2.0.0~rc1-1`
    vs `1:2.0.0-1`), plus RPM tilde prerelease vs caret post-release
    (`2.1.0~rc1-1` vs `2.1.0^git20260101-1`), always preserving raw strings
    (`coerced: false`).
  - **Track, product, and incomparable version handling**: `same_track`,
    `different_tracks` (same raw version `2.1.0` across editions), `unassigned`
    tracks, `different_products`, cross-scheme `scheme_mismatch` (`deb` vs
    `semver`), `opaque` raw equality (`equal_raw`) vs inequality
    (`incomparable`), and `unparseable` SemVer (`01.2.3`) without coercion.
  - **Platform and package ecosystem comparison**: `platform` (`linux` /
    `macos` / `windows`) compatibility counts without dropping rows,
    `package_type` filtering with `filtered_out_packages`, `shared_ecosystems`,
    `left_only_ecosystems` / `right_only_ecosystems`, `ambiguous_package_set`,
    and `platform_ecosystem_mismatch`.
  - **Unknown, unverified, and conflicting features, licenses, and evidence**:
    verified same/different features, explicitly `unknown` (`value: null`) and
    absent-side (`present: false`) features never inferred across releases,
    `unverified` / `conflicting` features, `matched` / `changed` / `unknown` /
    `incompatible` SPDX license claims, and `verified` / `partial` /
    `unverified` evidence rights.
- `negative-controls.json`: Synthetic fail-closed negative controls covering:
  - **Unit, device, tenant, install-count, and privacy leaks**:
    `CatalogLeakError` on `serial_number`, `installation_id`, `device_id`,
    `tenant_id`, `mac_address`, and `raw_value`; `ShellSecurityError` on
    `hosts_count` / `installed_count` (`installation_count_exposed`), private
    UUID/email/MAC strings (`private_value_in_card`), and shared-plane tenant
    context (`tenant_context_on_shared_catalog`).
  - **Route and query-state rejections**: UUID/email/MAC in URLs
    (`private_value_in_url`), serial/non-handle paths, single handles,
    identical handles, path traversal, partial `left`/`right`, unknown or
    duplicate query keys, control characters, and over-length values.
  - **Model, feature, license, evidence, and fixture validation**: missing or
    unpublishable evidence rights, missing `version_raw`, unsupported platform or
    package type, verified feature missing value or verified rights, unknown
    feature with non-null value, duplicate/invalid features, disagreeing license
    flags, invalid license expressions, non-synthetic fixtures, and boolean
    `http_status`.

All publishers, products, editions, releases, packages, features, licenses,
identifiers, UUIDs, and timestamps are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
