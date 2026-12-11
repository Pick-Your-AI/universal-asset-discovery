# E13-10 Synthetic Software Catalog Fixtures (`UAD-E13-WP10-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for [UAD-E13-WP10-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP10-T01-ST01.md) (#991), enforcing the contract in `docs/architecture/contracts/e13-10-catalog-software.md` against `services/api/catalog/software/software_catalog_api.py`.

## Files

- `cases.json`: Canonical synthetic catalog dataset (validated by `software_catalog_api.load_fixture` and `SoftwareCatalogStore`) and request cases with expected outputs covering:
  - Differing package aliases across ecosystems (`deb`, `rpm`, `pypi`, `npm`, `nuget`, `generic`) on the same and separate releases without merging packages or conflating package identities with products or installations.
  - Preserved ecosystem-specific raw version strings (`semver`, `deb` epoch/tilde `1:2.0~rc1-1`, `rpm` `1.2.3-4.el9`, `opaque` `nightly-20260301`) and observed-vs-declared version state conflicts (`generic` Windows artifact on a `semver` release).
  - Unknown release dates represented explicitly (`effective_from: null` and unparseable date string -> `release_date_status: "unknown"`, never invented).
  - Unverified, unknown, noassertion, superseded, and conflicting license claims (`license_unknown`, `license_incompatible`, `redistribution_blocked`) and unverified evidence rights (`rights: "unknown"`, `rights_verified: false`) alongside `synthetic` and `cleared` evidence.
  - Shared-catalog-plane authorization (`interactive_user` and `collector_service` with `catalog:read`), cursor pagination, and query filtering.
- `negative-controls.json`: Synthetic negative controls verifying:
  - Dataset-level rejection of unit/device/installation/tenant/serial leaks, non-canonical PURLs, version mismatches, dangling references, invalid redistribution on unresolved licenses, forbidden PURL qualifiers, opaque-comparable conflicts, invalid SPDX on resolved claims, and missing evidence.
  - Serve-time fail-closed `500 UAD_INTERNAL` on unpublishable evidence rights (`not_cleared`), leak-guard refusal (`CatalogLeakError`), tenant-plane/query rejection (`403 UAD_AUTH_TENANT_MISMATCH`), unit/device/install parameter rejection (`400 UAD_REQ_INVALID_FORMAT`), missing scope and write-method denial (`403 UAD_AUTH_FORBIDDEN`), cursor scope/filter/tamper/expiry rejection (`400 UAD_REQ_INVALID_CURSOR`), ambiguous multi-current license handling, and non-synthetic fixture rejection.

All publishers, products, editions, releases, PURLs, evidence locators, UUIDs, and timestamps are strictly synthetic (`"synthetic": true`, `"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
