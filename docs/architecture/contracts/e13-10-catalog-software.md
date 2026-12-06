# E13-10 - Software Catalog API Contract

Status: Accepted initial contract for `UAD-E13-WP10-T01` ([#969](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/969))

Parent: `UAD-E13-WP10` ([#953](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/953)) - native children: fixtures #991, contract verification #992.

## 1. Purpose and scope

This contract defines the read-only API that serves `software_catalog` product, edition, release, package and license records with evidence. It is a shared-catalog-plane surface: tenant-agnostic, `GET`-only, requiring `catalog:read`. It never serves installation, device, tenant or serial observations.

Implementation: `services/api/catalog/software/software_catalog_api.py`. Fixture: `services/api/catalog/software/fixtures.json`. Tests: `services/api/catalog/software/test_api_catalog_software.py`.

The catalog dataset is validated with the E02 universal software catalog model (#241) and the strict PURL parser (#718), so the API cannot drift from the catalog schema.

## 2. Plane and authorization

- The API is on the **shared catalog plane** (`software_catalog`). The base route `/api/v1/software/catalog` is the E13-01 route-matrix entry; subpaths are dispatched below it and always authorize against that base route with `catalog:read`.
- Tenant context must be absent. A request context carrying a tenant is denied with `403 UAD_AUTH_TENANT_MISMATCH`, as is a `tenant_id` query parameter.
- Both interactive users and collector service principals may read the catalog; no write method is accepted.
- `X-Request-Id` is required and echoed in the response and every problem document.
- Unit, installation and device parameters (`device_id`, `hostname`, `install_source`, `mac_address`, `serial*`, `udid`, `raw_value`, ...) are rejected with `400 UAD_REQ_INVALID_FORMAT`.

## 3. Resources

<!-- BEGIN RESOURCE TABLE -->
| resource | path | description |
|---|---|---|
| `index` | `/api/v1/software/catalog` | Service capabilities and resource list |
| `products` | `/api/v1/software/catalog/products` | Paginated software product identities |
| `product` | `/api/v1/software/catalog/products/{product_id}` | Product, publisher, editions and release summaries |
| `releases` | `/api/v1/software/catalog/releases` | Paginated release versions across the catalog |
| `release` | `/api/v1/software/catalog/releases/{release_id}` | Version, packages, license claims and evidence for one release |
| `packages` | `/api/v1/software/catalog/packages` | Paginated package identities; ?purl= resolves one canonical PURL |
| `licenses` | `/api/v1/software/catalog/licenses` | Paginated license claims with unknown/incompatible flags |
<!-- END RESOURCE TABLE -->

Path parameters are catalog IDs (`uad-sw-prod:`, `uad-sw-rel:`); package identities are PURLs and are resolved through the `purl` query parameter, never a path segment.

## 4. Identity model

- **Publisher -> product -> edition -> release -> package.** A release is one raw version of one edition (or of a product when the edition is null); a package is one ecosystem/OS/architecture artifact of exactly one release.
- **Package identity is a canonical PURL** (`pkg:type/namespace/name@version?qualifiers#subpath`), validated by both the strict PURL parser and the catalog model. The PURL version must equal the release `version_raw`.
- **A package is an artifact identity, not an installation.** Installation rows, paths and counts live in `user_data` and are rejected here (`record_kind: "package_identity"`).
- **License claims are append-only.** A claim may supersede another; superseded claims stay served with `current: false`. If two claims on one subject are both current, the API reports `ambiguous: true` and `current_claim_id: null`.

## 5. Version and platform semantics

- `version_raw` is always served exactly as published. It is never coerced to SemVer or another scheme.
- Each release carries its declared `version_scheme` (`semver`, `pep440`, `deb`, `rpm`, `opaque`) and `version_state` (`comparable`, `opaque`, `unparseable`).
- Each package is additionally compared under its own ecosystem (`deb`, `rpm`, `pep440`, `semver`; `generic`/`nuget` are `opaque`). `version_state_observed`, `version_state_declared` and `version_state_conflict` are reported side by side; a generic Windows download of a SemVer release is honestly flagged as a conflict rather than coerced.
- Packages carry their own `os` and `arch`. A release may have several platform packages (deb, rpm, pypi, generic); they are never merged.
- A release with a null or unparseable `effective_from` is served with `release_date_status: "unknown"`; no date is invented.

## 6. License claims and flags

| Status | `spdx_expression` | Meaning |
| --- | --- | --- |
| `resolved` | valid SPDX expression (no NOASSERTION/NONE) | declared license |
| `noassertion` | `NOASSERTION` | source made no assertion |
| `unresolved` | `null` | no license resolved |
| `conflicting` | `null` | sources disagree |

Every claim view carries:

- `license_unknown` - true when `status != resolved`; the expression (NOASSERTION or null) is preserved, never replaced by a guess;
- `license_incompatible` - true when `status == conflicting` or `redistribution == blocked_until_reviewed`; this is catalog metadata, not a legal determination;
- `redistribution_blocked` - true when `redistribution == blocked_until_reviewed`;
- `current` and `supersedes`, so a reviewer can see which claim is active.

## 7. Evidence and rights

Every served record carries evidence edges `{kind, source, locator, terms, rights, rights_verified, retrieved_at}`.

- A declared `rights` value outside `cleared`, `synthetic` or `unknown` (for example `not_cleared`) is refused at serve time and the response fails closed as `500 UAD_INTERNAL` without details.
- Missing rights are served as `"rights": "unknown"` with `rights_verified: false` - the software catalog contract does not require a rights field, so the API reports the gap instead of inventing a clearance.
- Evidence is never fabricated: a record without evidence is refused.

## 8. No user, device, installation or serial data

The API reuses the E02 leak predicate on every response. At any depth the following are refused: `tenant_id`, `user_id`, `device_id`, `device_uuid`, `enrollment_id`, `observation_id`, `installation_id`, `install_id`, `install_path`, `hostname`, `raw_value`, `raw_payload`, and any key containing `serial` or `install`. PURL qualifier keys are additionally checked against the same rules, so a `device_id` qualifier cannot smuggle unit data inside a package identity.

## 9. Cursor pagination

- Collections return exactly `{cursor, next_cursor, items[]}`.
- Cursors are E13-01 HMAC-SHA256 signed keyset tokens: payload `{version, resource, tenant_id, last_key, direction, issued_at}`, `tenant_id` always null, secret at least 32 bytes, 300 s default TTL.
- The resource binding includes canonical filters, so a cursor cannot be replayed against another resource or filter set.
- `limit` defaults to 50 and is bounded at 200; there is no offset or page number.

## 10. Error dispositions

Problems are E13-01 RFC 9457 documents (`application/problem+json`) with canonical fields and empty details.

| Condition | Code | HTTP |
| --- | --- | --- |
| Tenant context on the catalog plane | `UAD_AUTH_TENANT_MISMATCH` | 403 |
| Missing scope, wrong principal, write method | `UAD_AUTH_FORBIDDEN` | 403 |
| Unknown product/release/package or route | `UAD_RESOURCE_NOT_FOUND` | 404 |
| Unit parameter, invalid/non-canonical PURL, unknown parameter | `UAD_REQ_INVALID_FORMAT` | 400 |
| Invalid, expired or cross-scope cursor | `UAD_REQ_INVALID_CURSOR` | 400 |
| Unpublishable evidence or leak detected | `UAD_INTERNAL` | 500 |

## 11. Input contract and fixture

`fixtures.json` is labeled synthetic and contains the catalog dataset (`catalog`), request cases (`requests`) and dataset negative controls (`dataset_cases`).

<!-- BEGIN REQUEST TABLE -->
| case | method | path | expected |
|---|---|---|---|
| `index` | GET | `/api/v1/software/catalog` | 200 |
| `products` | GET | `/api/v1/software/catalog/products` | 200 |
| `product-detail` | GET | `/api/v1/software/catalog/products/{product_id}` | 200 |
| `releases` | GET | `/api/v1/software/catalog/releases` | 200 |
| `release-detail-community` | GET | `/api/v1/software/catalog/releases/{release_id}` | 200 |
| `release-detail-nightly` | GET | `/api/v1/software/catalog/releases/{release_id}` | 200 |
| `packages` | GET | `/api/v1/software/catalog/packages` | 200 |
| `package-lookup` | GET | `/api/v1/software/catalog/packages` | 200 |
| `package-missing` | GET | `/api/v1/software/catalog/packages` | 404 UAD_RESOURCE_NOT_FOUND |
| `package-noncanonical` | GET | `/api/v1/software/catalog/packages` | 400 UAD_REQ_INVALID_FORMAT |
| `licenses` | GET | `/api/v1/software/catalog/licenses` | 200 |
| `licenses-filtered` | GET | `/api/v1/software/catalog/licenses` | 200 |
| `tenant-query-denied` | GET | `/api/v1/software/catalog/products` | 403 UAD_AUTH_TENANT_MISMATCH |
| `device-query-denied` | GET | `/api/v1/software/catalog/packages` | 400 UAD_REQ_INVALID_FORMAT |
| `install-query-denied` | GET | `/api/v1/software/catalog/packages` | 400 UAD_REQ_INVALID_FORMAT |
| `tenant-context-denied` | GET | `/api/v1/software/catalog/products` | 403 UAD_AUTH_TENANT_MISMATCH |
| `missing-scope` | GET | `/api/v1/software/catalog/products` | 403 UAD_AUTH_FORBIDDEN |
| `write-method-denied` | POST | `/api/v1/software/catalog/products` | 403 UAD_AUTH_FORBIDDEN |
| `invalid-cursor` | GET | `/api/v1/software/catalog/releases` | 400 UAD_REQ_INVALID_CURSOR |
| `unknown-route` | GET | `/api/v1/software/catalog/products/extra/segments` | 404 UAD_RESOURCE_NOT_FOUND |
| `collector-reads-software` | GET | `/api/v1/software/catalog/releases` | 200 |
| `duplicate-query-parameter` | GET | `/api/v1/software/catalog/releases` | 400 UAD_REQ_INVALID_FORMAT |
<!-- END REQUEST TABLE -->

Dataset negative controls patch the catalog and expect either the E02 validator's error prefix (`leak:`, `non-canonical purl:`, `purl version differs from release:`, `dangling reference:`, ...) or the API's own strict-PURL refusal (`forbidden qualifier`). The store must refuse the dataset in both cases.

## 12. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/catalog/software/
```

The suite covers every request case, canonical problem documents, the shared-plane read-only index, differing package aliases, per-ecosystem version states, unknown release dates, unknown/incompatible license flags, license ambiguity (cross-checked with the catalog model's `current_license`), leak guards, dataset negative controls, cursor binding to resource and filters, non-synthetic fixture rejection and document/fixture sync.

## 13. Deferred

- No PostgreSQL or live HTTP server: the contract is exercised against an in-memory validated store.
- OpenAPI emission, ETag/conditional reads and rate limiting are E13-wide concerns.
- SPDX identifiers are syntax-checked, not compared with the official SPDX list.
- Native children #991/#992 own the planned `tests/fixtures/uad/e13/catalog/software/` and `tests/contracts/uad/e13/catalog/software/` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`; this API does not upgrade it.

## 14. References

- Three collections: `docs/architecture/three-collections.md`
- Separate collections ADR: `docs/adrs/0001-separate-collections.md`
- E13-01 API conventions: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-03 authorization policy: `docs/architecture/contracts/e13-03-auth-policy.md`
- E14-04 software catalog tables: `docs/architecture/contracts/e14-04-software_catalog-tables.md`
- E02 software catalog model: `schemas/software-catalog/universal-software-catalog-model/`
- Package identifiers: `schemas/software-catalog/package-identifiers/`
- PURL specification: https://github.com/package-url/purl-spec
- RFC 9457: https://www.rfc-editor.org/rfc/rfc9457
