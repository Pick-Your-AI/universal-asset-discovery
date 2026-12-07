# Software Catalog: Identity Coordinates and Licensing Evidence (`UAD-E19-WP05-T01`)

- **Work items:** [UAD-E19-WP05-T01 (#1414)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1414) · parent [UAD-E19-WP05 (#1392)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1392) · subtask [UAD-E19-WP05-T01-ST01 (#1435)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1435)
- **Authoritative contracts & schemas:** [Three independent collections](../architecture/three-collections.md), [Software catalog data model](../data-model/software-catalog.md), [ADR 0001](../adrs/0001-separate-collections.md), [Universal software catalog model](../../schemas/software-catalog/universal-software-catalog-model/contract.json) ([software_catalog.py](../../schemas/software-catalog/universal-software-catalog-model/software_catalog.py)), [Software editions](../../schemas/software-catalog/editions/software-editions.schema.json) ([software_editions.py](../../schemas/software-catalog/editions/software_editions.py)), [Package identifiers](../../schemas/software-catalog/package-identifiers/schema.v1.json) ([purl.py](../../schemas/software-catalog/package-identifiers/purl.py), [versions.py](../../schemas/software-catalog/package-identifiers/versions.py), [validator.py](../../schemas/software-catalog/package-identifiers/validator.py)), [Platform compatibility](../../schemas/software-catalog/platform-compatibility/platform-compatibility.schema.json) ([platform_compatibility.py](../../schemas/software-catalog/platform-compatibility/platform_compatibility.py)), [Licensing metadata](../../schemas/software-catalog/licensing-metadata/licensing-metadata.schema.json) ([licensing_metadata.py](../../schemas/software-catalog/licensing-metadata/licensing_metadata.py)), [SPDX integration](../../schemas/software-catalog/spdx-integration/spdx-integration.schema.json) ([spdx_integration.py](../../schemas/software-catalog/spdx-integration/spdx_integration.py)), [Software catalog tables](../../database/software_catalog/tables/software_catalog_tables.sql), [Software product matching](../../packages/uad_software_product_matching/software_product_matching.py), [Software version matching](../../packages/uad_software_version_matching/software_version_matching.py), [Ingest software matching](../../services/ingest/matching/software/matching_software.py)
- **Source-pinned synthetic fixture:** [`tests/fixtures/catalog/e19-wp05/software-identity-licensing.json`](../../tests/fixtures/catalog/e19-wp05/software-identity-licensing.json)
- **Contract verification suite:** [`tests/contracts/test_e19_wp05_explain_software_identity_licens.py`](../../tests/contracts/test_e19_wp05_explain_software_identity_licens.py)

This document explains `software_catalog` identity coordinates (publisher, product, edition, version, platform, and canonical package URL) and the strict separation between reported license evidence, concluded maintainer review, and compatibility/redistribution decisions. All examples are strictly synthetic and source-pinned against repository contracts, with zero unit or installation records stored in `software_catalog`.

---

## 1. Architectural Boundaries and Invariants

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` are isolated with separate owner roles and access policies ([ADR 0001](../adrs/0001-separate-collections.md)).
2. **Zero unit or installation records in `software_catalog`:** Individual installations (`installation_id`, `install_id`, `install_path`, `installed_at`, `installed_on`), device/unit identifiers (`device_id`, `device_uuid`, `serial_number`, `unit_serial`, `hostname`, `mac_address`), tenant/user keys (`tenant_id`, `user_id`, `principal_id`, `enrollment_id`, `observation_id`), and raw payloads (`raw_value`, `raw_payload`) belong exclusively in `user_data`. `software_catalog` refuses keys matching `forbidden_fields` or substrings `serial` and `install` at schema validation, licensing/SPDX/edition/compatibility admission, and PostgreSQL `CHECK` constraints ([software_catalog_tables.sql](../../database/software_catalog/tables/software_catalog_tables.sql)).
3. **Source payload lineage preserved:** Raw installation observations stay in `user_data` conforming to [schemas/observations/v1.json](../../schemas/observations/v1.json) and [source-provenance.md](../data-model/source-provenance.md), linking to catalog records via `catalog_id` and `match_confidence` without altering catalog identity or leaking unit identifiers into catalog queries ([matching_software.py](../../services/ingest/matching/software/matching_software.py)).
4. **Unverified, unresolved, and opaque fields stay explicit:** Unresolved licenses remain `unresolved` (`spdx_expression: null`), `noassertion` (`"NOASSERTION"`), or `unknown` (`license_unknown: true`) rather than guessing a license. Opaque versions (`brew`, `macos_bundle`) remain `opaque` rather than coercing to SemVer, and advertised (`declared`) platform support never auto-promotes into `observed_supported`.
5. **Passive discovery only:** Catalog resolution, licensing evaluation, and platform compatibility checks never start, control, or authorize compute workloads. Compute participation requires a separate explicit opt-in defaulting to `off`.

---

## 2. Software Identity Coordinates (`software_catalog`)

Canonical software catalog identities conform to [contract.json](../../schemas/software-catalog/universal-software-catalog-model/contract.json) and [software_catalog_tables.sql](../../database/software_catalog/tables/software_catalog_tables.sql):

| Entity | ID Prefix / Key | Composite Uniqueness | Coordinate Role |
| --- | --- | --- | --- |
| `publishers` | `uad-sw-pub:<slug>` | `name` | Verified or candidate publisher identity with `evidence[]` |
| `products` | `uad-sw-prod:<slug>` (or UUIDv5) | `(publisher_id, product_slug, product_kind)` | Separates upstream projects, forks, and distributions |
| `editions` | `uad-sw-ed:<slug>` (or UUIDv5) | `(product_id, edition_slug)` | Product variant (`ui_edition`), distinct from `package_flavor` and `license_rights` |
| `releases` | `uad-sw-rel:<slug>` | `(product_id, edition_id, version_raw)` | Exact `version_raw` + `version_scheme` (`semver`, `pep440`, `deb`, `rpm`, `opaque`) + `version_state` |
| `packages` | Canonical `pkg:` PURL | `canonical_purl` | Platform/ecosystem artifact (`type`, `namespace`, `name`, `version`, `os`, `arch`, sorted `qualifiers`) |
| `platform_compatibility` | `(product, release, os, arch)` | `(release_id, platform, architecture)` | Separate `declared` vs `tested` compatibility claims with explicit `bound` (`inclusive` / `exclusive`) |
| `license_claims` | `uad-sw-lic:<slug>` | Append-only per `subject_id` + `supersedes` | Reported `spdx_expression`, `status`, `redistribution`, `evidence[]`, `effective_from` |

### 2.1 Why Identity Tuples Keep Editions and Platform Packages Distinct

- **Two editions at the same version stay distinct:** `Example Suite` `Community` `2.4.0` (`uad-sw-rel:example-suite-community-2.4.0`) and `Example Suite` `Enterprise` `2.4.0` (`uad-sw-rel:example-suite-enterprise-2.4.0`) share `product_id` and `version_raw`, yet differ on `edition_id`. Under [software_editions.py](../../schemas/software-catalog/editions/software_editions.py), `ui_edition`, `package_flavor`, and `license_rights` are three independent qualifiers; `license_rights` is never copied automatically from `ui_edition`.
- **Platform-specific packages stay distinct under one release:** Under `uad-sw-rel:example-suite-community-2.4.0`, the Debian `amd64` package (`pkg:deb/example/example-suite@2.4.0?arch=amd64`), the RPM `aarch64` package (`pkg:rpm/example/example-suite@2.4.0?arch=aarch64`), and the PyPI wheel (`pkg:pypi/example-suite@2.4.0`) share `(product_id, edition_id, version_raw)` while remaining distinct by `(os, arch, canonical_purl)`.
- **PURLs preserve case and sort qualifiers:** Per [purl.py](../../schemas/software-catalog/package-identifiers/purl.py) and [software_catalog.py](../../schemas/software-catalog/universal-software-catalog-model/software_catalog.py), `type` is lowercased, qualifiers are sorted alphabetically (`arch=...&os=...`), and `parsed["version"]` must equal the parent release's `version_raw`.
- **Ecosystem version ordering is never globally coerced:** Under [versions.py](../../schemas/software-catalog/package-identifiers/versions.py), `semver`, `pep440`, `deb`, `rpm`, and `msi` compare under their own rules (`comparable`), `brew` and `macos_bundle` compare by exact raw equality only (`opaque`), and unparseable strings remain `unparseable`.

---

## 3. Synthetic Identity & Platform Samples (Source-Pinned)

The samples below replay directly against `software_catalog.py`, `PackageIdentifierStore`, and `SoftwareEditionsStore` using [`software-identity-licensing.json`](../../tests/fixtures/catalog/e19-wp05/software-identity-licensing.json):

<!-- BEGIN software-identity-summary -->
| Sample ID | Edition | `version_raw` (`scheme` / `state`) | Platform (`os` / `arch`) | Canonical PURL | License Status / Redistribution |
| --- | --- | --- | --- | --- | --- |
| `sample-community-deb-amd64` | `Community` | `2.4.0` (`semver` / `comparable`) | `linux` / `amd64` | `pkg:deb/example/example-suite@2.4.0?arch=amd64` | `resolved` (`MIT`) / `allowed_with_notices` |
| `sample-enterprise-win-x86_64` | `Enterprise` | `2.4.0` (`semver` / `comparable`) | `windows` / `x86_64` | `pkg:generic/example-publisher/example-suite-enterprise@2.4.0?arch=x86_64&os=windows` | `noassertion` (`NOASSERTION`) / `blocked_until_reviewed` |
| `sample-community-rpm-aarch64` | `Community` | `2.4.0` (`semver` / `comparable`) | `linux` / `aarch64` | `pkg:rpm/example/example-suite@2.4.0?arch=aarch64` | `unresolved` (`null`) / `blocked_until_reviewed` |
| `sample-community-pypi-any` | `Community` | `2.4.0` (`semver` / `comparable`) | `any` / `any` | `pkg:pypi/example-suite@2.4.0` | `conflicting` (`null`) / `not_evaluated` |
| `sample-nightly-macos-arm64` | `null` (nightly) | `nightly-20261201` (`opaque` / `opaque`) | `macos` / `arm64` | `pkg:generic/example-publisher/example-suite-community-nightly@nightly-20261201?arch=arm64&os=macos` | `resolved` (`Apache-2.0 WITH LLVM-exception AND MIT`) / `allowed_with_notices` |
<!-- END software-identity-summary -->

### 3.1 Community Edition Debian `amd64` Package (`sample-community-deb-amd64`)

<!-- BEGIN sample-edition-community-deb -->
```json
{
  "id": "pkg:deb/example/example-suite@2.4.0?arch=amd64",
  "release_id": "uad-sw-rel:example-suite-community-2.4.0",
  "os": "linux",
  "arch": "amd64",
  "evidence": [
    {
      "source": "synthetic-publisher-release-index",
      "retrieved_at": "2026-12-01T00:00:00Z",
      "locator": "apt/pool/example-suite_2.4.0_amd64.deb"
    }
  ]
}
```
<!-- END sample-edition-community-deb -->

### 3.2 Enterprise Edition Windows `x86_64` Package (`sample-enterprise-win-x86_64`)

<!-- BEGIN sample-edition-enterprise-win -->
```json
{
  "id": "pkg:generic/example-publisher/example-suite-enterprise@2.4.0?arch=x86_64&os=windows",
  "release_id": "uad-sw-rel:example-suite-enterprise-2.4.0",
  "os": "windows",
  "arch": "x86_64",
  "evidence": [
    {
      "source": "synthetic-publisher-release-index",
      "retrieved_at": "2026-12-01T00:00:00Z",
      "locator": "downloads/windows/example-suite-enterprise-2.4.0-x86_64.msi"
    }
  ]
}
```
<!-- END sample-edition-enterprise-win -->

### 3.3 Platform-Specific RPM `aarch64` Package with Unresolved License (`sample-community-rpm-aarch64`)

<!-- BEGIN sample-platform-rpm-unresolved -->
```json
{
  "id": "pkg:rpm/example/example-suite@2.4.0?arch=aarch64",
  "release_id": "uad-sw-rel:example-suite-community-2.4.0",
  "os": "linux",
  "arch": "aarch64",
  "evidence": [
    {
      "source": "synthetic-publisher-release-index",
      "retrieved_at": "2026-12-01T00:00:00Z",
      "locator": "rpm/aarch64/example-suite-2.4.0-1.aarch64.rpm"
    }
  ]
}
```
<!-- END sample-platform-rpm-unresolved -->

---

## 4. Reported License Evidence vs. Maintainer & Compatibility Decisions (`UAD-E19-WP05-T01-ST01`)

License attribution and compatibility are modeled across three separate states so a package string, marketing banner, or `public_access: true` flag is never mistaken for approval:

1. **Reported / Declared Evidence (`declared_license`, `spdx_expression`, `claim_origin`):**
   - `claim_origin` (`submitted`, `observed`, `inferred`) and `spdx_field` (`declared`, `concluded`) record where a claim came from without rewriting prior claims ([spdx_integration.py](../../schemas/software-catalog/spdx-integration/spdx_integration.py)).
   - Parsing an SPDX expression against the pinned SPDX License List v3.29.0 always emits `permission: "not_verified"`. `NOASSERTION` and `NONE` are kept distinct from expressions (`assertion_kind: "no_assertion"` / `"no_license_information"`).
   - Local `LicenseRef-` identifiers retain their submitting `document_namespace` scope (`scope: "document:<ns>"`).
2. **Concluded Maintainer Review (`concluded_review`):**
   - Under [licensing_metadata.py](../../schemas/software-catalog/licensing-metadata/licensing_metadata.py), a review records `concluded.license_kind` in `{declared, missing, unknown, custom, marketing_label_only}` alongside `reviewer`, `at`, and `attribution[]`.
   - Reviews never mutate `declared_license`. A package claiming `MIT` whose source file contains custom terms keeps `declared_license.spdx: "MIT"` while recording `concluded_review.concluded.license_kind: "custom"`.
   - A marketing label such as `"Free Community Edition"` is classified `license_kind: "marketing_label_only"`, not a software license.
3. **Actual Compatibility & Redistribution Decision (`redistribution_decision`, `platform_compatibility`):**
   - Every submitted claim starts with `redistribution_decision.decision: "held"`, even when `public_access: true` (`public_access_is_not_a_grant: true`).
   - Calling `set_decision` before `record_review` is refused (`decision_without_review`).
   - Unresolved, `NOASSERTION`, `unknown`, `custom`, `missing`, `marketing_label_only`, and `conflicting` claims hold redistribution (`held` / `blocked_until_reviewed` / `not_evaluated`).
   - Platform compatibility ([platform_compatibility.py](../../schemas/software-catalog/platform-compatibility/platform_compatibility.py)) tracks `declared` vs `tested` OS ranges independently: declared claims resolve `declared_supported` (never promoted to `observed_supported`), untested platforms resolve `unknown`, conflicting tested claims resolve `contradictory`, and tests older than newer declared claims flag `stale_evidence: true`.

<!-- BEGIN license-attribution-matrix -->
| Case ID | Subject ID | Evidence Origin / `declared_license` | SPDX Status / `permission` | Maintainer `concluded_review` | Redistribution Decision | Platform Compatibility Outcome |
| --- | --- | --- | --- | --- | --- | --- |
| `lic-case-declared-approved` | `uad-sw-rel:example-suite-community-2.4.0` | `submitted` / `MIT` | `all_listed` / `not_verified` | `declared` (`MIT`) | `approved` (explicit post-review) | `observed_supported` (`ubuntu >= 22.04`) |
| `lic-case-public-access-custom-held` | `uad-sw-rel:example-suite-enterprise-2.4.0` | `submitted` / `MIT` (`public_access: true`) | `all_listed` / `not_verified` | `custom` (source text differs) | `held` (`public_access_is_not_a_grant`) | `declared_supported` (`windows >= 10.0`) |
| `lic-case-marketing-label-held` | `pkg:generic/example-publisher/example-suite-enterprise@2.4.0?arch=x86_64&os=windows` | `observed` / `marketing_label: "Free Community Edition"` (`public_access: true`) | `not_applicable` (`NOASSERTION`) / `not_verified` | `marketing_label_only` | `held` (`blocked_until_reviewed`) | `unknown` (`untested_platform` for `alpine`) |
| `lic-case-unresolved-rpm-unknown` | `pkg:rpm/example/example-suite@2.4.0?arch=aarch64` | `observed` / `{}` (`spdx_expression: null`) | `not_applicable` (`NOASSERTION`) / `not_verified` | `unknown` (`claim_text_ref` kept) | `held` (`blocked_until_reviewed`) | `stale_evidence: true` (`ubuntu 22.04`) |
| `lic-case-conflicting-pypi` | `pkg:pypi/example-suite@2.4.0` | `inferred` / `null` (`conflicting`) | `not_applicable` / `not_verified` | `unknown` (`sources disagree`) | `held` (`not_evaluated`) | `contradictory` (`conflicting_tested_claims`) |
| `lic-case-doc-scoped-licenseref` | `uad-sw-rel:example-suite-community-nightly-20261201` | `observed` / `Apache-2.0 WITH LLVM-exception AND LicenseRef-ExampleCustom` | `all_listed` + `document_scoped` / `not_verified` | `custom` (`document_scoped`) | `held` (`blocked_until_reviewed`) | `unsupported` (`ubuntu 20.04` below min `22.04`) |
<!-- END license-attribution-matrix -->

---

## 5. Offline Verification

Run the contract test suite and artifact validator from `<worktree>` using Python 3.12+ stdlib and synthetic fixtures only:

```bash
cd <worktree>
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/contracts/test_e19_wp05_explain_software_identity_licens.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
```
