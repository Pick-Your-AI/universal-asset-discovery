# E15-07 - Dashboard Software Catalog Browse Contract

Status: Accepted initial contract for `UAD-E15-WP07-T01` ([#1092](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1092))

Parent: `UAD-E15-WP07` ([#1076](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1076)) - native children: fixtures #1121, contract verification #1122. Depends on the E13-10 software catalog API ([#969](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/969)); builds on the E15-01 shell.

## 1. Purpose and scope

This contract defines the shared-plane software catalog browser: URL-safe routing with opaque handles, products browsed by edition, package and supported platform, with release/channel/package-ecosystem and unverified-license states kept distinct, no installation counts by default, no tenant/unit/install/serial data, WCAG 2.2 AA semantics and keyboard order.

Implementation: `apps/dashboard/software/browse/software_browse_routes.py` and `software_browse_model.py`. Fixture: `apps/dashboard/software/browse/fixtures.json`. Tests: `apps/dashboard/software/browse/test_dashboard_software_browse.py`.

The browser is read-only and shared-plane: it consumes E13-10 API documents and never touches a device or an installation (ADR 0002).

## 2. Shared plane and URL-safe routing

- Every browse route is on the **shared catalog plane**; tenant context is rejected with `tenant_context_on_shared_catalog` (E15-01 section 2).
- Products, releases and packages are addressed by opaque handles: `swp_`/`swr_`/`pkg_` plus 16 hex characters of SHA-256 over the catalog ID. Raw IDs and PURLs never appear in the URL.
- UUID/MAC/email-shaped handles are rejected as private URL values; malformed or multi-segment handles are contract errors.
- Query state is public taxonomy only and route-specific: `platform` and `package_type` on the release route, nothing on the index, product or package routes. Tenant, device, install, serial and unknown keys are rejected. Pagination cursors stay in shell memory.

<!-- BEGIN ROUTE TABLE -->
| route | path | plane | tenant context | query state |
|---|---|---|---|---|
| `software-index` | `/catalog/software` | shared_catalog | forbidden | none |
| `product-detail` | `/catalog/software/products/{product_handle}` | shared_catalog | forbidden | none |
| `release-detail` | `/catalog/software/releases/{release_handle}` | shared_catalog | forbidden | `package_type`, `platform` |
| `package-detail` | `/catalog/software/packages/{package_handle}` | shared_catalog | forbidden | none |
<!-- END ROUTE TABLE -->

## 3. Product card: editions, releases and publisher identity

- `editions` (channels), `releases` and the publisher identity are separate lists; a release names its `edition_id` and an edition never absorbs a release.
- The same raw version under two editions is two releases (`same_version_in_multiple_editions: true`), never merged.
- Publishers are keyed by ID, not display name: two publishers may share a name and still produce distinct cards (`publisher_id` differs).

## 4. Release card: version, package ecosystem and platform

- `release.version` keeps `raw` exactly as published with its `scheme` and `state` and `coerced: false`.
- Each package keeps its canonical PURL, ecosystem (`deb`, `rpm`, `pep440`, `semver`, `opaque`), OS, architecture, observed/declared version state and conflict flag. Packages are never merged across ecosystems.
- `platform_filter` annotates compatibility (`any` matches every platform); it never drops a row. `platform_summary` counts compatible, incompatible and unknown packages.
- `package_type` filters rows and reports `filtered_out_packages`.
- `package_ecosystems` and `architectures` are grouped views derived from the package rows, not replacements for them.

## 5. License flags

License claims keep `status`, the exact `spdx_expression` (`NOASSERTION` or null preserved), `redistribution`, `current`/`supersedes` and the flags:

- `license_unknown`: status is not `resolved`;
- `license_incompatible`: status `conflicting` or redistribution `blocked_until_reviewed` (catalog metadata, not a legal determination);
- `redistribution_blocked`.

The browse view recomputes the flags and rejects a claim whose stored flags disagree. `license_summary.state` is `unknown` when no claim exists (a missing license is unknown, not "no license"), `incompatible` when any claim is incompatible, `unknown` when any claim is unresolved, otherwise `resolved`.

## 6. No installation counts or unit data

- Only catalog counts are exposed (`counts: "catalog_only"`); `hosts_count`, `installed_count`, `installation_count`, `device_count` and `host_count` are rejected by `assert_card_safe`.
- The E13-10 leak predicate rejects `installation_id`, `install_path`, tenant/device IDs, hostnames, raw payloads and any key containing `serial` or `install`.
- License claim evidence and package evidence are shown; a record without evidence is refused.

## 7. States and boundaries

| State | Meaning | ARIA |
| --- | --- | --- |
| `loading` (< 1500 ms) / `slow` | request in flight | `status`, polite, busy |
| `ready` / `empty` | records returned / zero records | `status`, polite |
| `denied` | 401/402/403 | `alert`, assertive |
| `error` | 404/429/5xx/unknown | `alert`, assertive, `retryable` when canonical |

Messages come from the E13-01 catalog only; raw server text is never announced.

## 8. WCAG 2.2 AA semantics and keyboard

- Page `h1` "Software catalog" (`software-browse-heading`), product `h2`, release/package/license `h3`.
- Lists use `role=list`/`listitem`; sections are labelled regions.
- Live regions `status-region` (polite) and `alert-region` (assertive), atomic announcements.
- Skip link first focusable, landmark DOM order, full keyboard set, 44 px targets, 640/1024 px breakpoints, non-color-only status.
- Target criteria include 1.3.1, 1.4.3, 2.1.1, 2.1.2, 2.4.1, 2.4.3, 2.4.7, 2.4.11, 2.5.8, 3.3.7 and 4.1.3.

## 9. Input contract and fixture

Catalog data comes from the E13-10 synthetic fixture `services/api/catalog/software/fixtures.json`; this browse fixture adds routing, query, state, card and dataset expectations over the API documents. Dataset cases patch the E13-10 catalog with the E02 model's `apply_patch` operations.

<!-- BEGIN CASE TABLE -->
| case | group | expected |
|---|---|---|
| `index` | routes | match=True, route=software-index, handle=False |
| `product` | routes | match=True, route=product-detail, handle=True |
| `release` | routes | match=True, route=release-detail, handle=True |
| `package` | routes | match=True, route=package-detail, handle=True |
| `uuid-in-path` | routes | error=private_value_in_url |
| `serial-in-path` | routes | error=contract |
| `two-handles` | routes | error=contract |
| `unknown` | routes | match=False |
| `valid-platform` | query_states | valid=True, canonical=platform=macos |
| `valid-package-type` | query_states | valid=True, canonical=package_type=deb |
| `valid-both` | query_states | valid=True, canonical=package_type=rpm&platform=linux |
| `tenant-id` | query_states | error=private_value_in_url |
| `device-id` | query_states | error=private_value_in_url |
| `install-source` | query_states | error=private_value_in_url |
| `uuid-value` | query_states | error=private_value_in_url |
| `invalid-platform` | query_states | error=contract |
| `invalid-package-type` | query_states | error=contract |
| `filter-on-index` | query_states | error=contract |
| `duplicate-key` | query_states | error=contract |
| `loading` | states | status=loading, aria_busy=True, politeness=polite |
| `slow` | states | status=slow, aria_busy=True, politeness=polite |
| `ready` | states | status=ready, aria_busy=False |
| `empty` | states | status=empty, aria_busy=False |
| `denied-403` | states | status=denied, code=UAD_AUTH_FORBIDDEN, retryable=False, politeness=assertive |
| `error-503` | states | status=error, code=UAD_DEPENDENCY_UNAVAILABLE, retryable=True, politeness=assertive |
| `error-404` | states | status=error, code=UAD_RESOURCE_NOT_FOUND, retryable=False |
| `unknown-problem` | states | status=error, code=UAD_UNKNOWN, retryable=False |
| `product-editions-and-releases` | cards | editions=2, releases=3, distinct_versions=2, same_version_multiple_editions=True, publishers=1 |
| `release-package-ecosystems` | cards | packages=4, distinct_package_types=4, distinct_ecosystems=4, platform_unknown=4, license_claims=3, license_unknown=True, license_incompatible=True |
| `release-platform-macos-filter` | cards | packages=4, platform_compatible=1, platform_incompatible=3 |
| `release-package-type-deb` | cards | packages=1, filtered_out_packages=3 |
| `package-pypi` | cards | ecosystem=pep440, version_state=comparable, version_state_conflict=False, os=any, arch=any |
| `product-list` | cards | cards=1, state=ready |
| `product-list-empty` | cards | cards=0, state=empty |
| `duplicate-publisher-names` | dataset_cases | product_cards=2, same_publisher_name=True, distinct_publisher_ids=2 |
| `missing-license` | dataset_cases | license_state=unknown, license_claims=0, license_unknown=True |
| `platform-ecosystem-mismatch` | dataset_cases | mismatch_packages=1 |
<!-- END CASE TABLE -->

`load_fixture` requires the synthetic label, the API fixture reference and non-empty uniquely identified case groups.

## 10. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/software/browse/
```

The suite covers API availability, route matching and rejected URL values, route-specific query state, opaque handle stability, shared-plane tenant refusal, boundary states, card expectations, edition/release/package/license separation, absence of installation counts and unit data, fail-closed guards, dataset cases (duplicate publisher names, missing license, platform mismatch), accessibility semantics, fixture validation and document/fixture sync.

## 11. Deferred

- No browser, DOM or CSS rendering; contrast is measured on real components later.
- No live API calls: tests consume recorded E13-10 documents.
- Pagination interaction across the API cursor is shell-state work; cursors are not in the URL.
- Native children #1121/#1122 own the planned `tests/fixtures/uad/e15/...` and `tests/contracts/uad/e15/...` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 12. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-05 hardware browse: `docs/architecture/contracts/e15-05-hardware-browse.md`
- E13-10 software catalog API: `docs/architecture/contracts/e13-10-catalog-software.md`
- Three collections: `docs/architecture/three-collections.md`
- Security architecture: `docs/architecture/security.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- PURL specification: https://github.com/package-url/purl-spec
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
