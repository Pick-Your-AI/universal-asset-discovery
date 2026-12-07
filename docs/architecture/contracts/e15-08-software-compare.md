# E15-08 - Dashboard Software Release Comparison Contract

Status: Accepted initial contract for `UAD-E15-WP08-T01` ([#1093](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1093))

Parent: `UAD-E15-WP08` ([#1077](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1077)) - native children: fixtures #1123, contract verification #1124. Consumes E13-10 software catalog API documents ([#969](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/969)) and delegates native version ordering to the E02/E10 package-identifier comparator; builds on the E15-01 shell.

## 1. Purpose and scope

This contract defines the shared-plane software release comparison view: URL-safe routing with opaque release handles, side-by-side comparison of two `software_catalog` releases on verified evidence and platform while preserving native version semantics (`coerced: false`), keeping distinct release tracks separate, leaving unknown/incomparable versions, features, licenses and evidence rights explicit, exposing zero installation counts or unit/tenant data, and maintaining WCAG 2.2 AA semantics and keyboard order.

Implementation: `apps/dashboard/software/compare/e15_wp08_compare_software_releases_on_verified_evidence_a_routes.py` and `e15_wp08_compare_software_releases_on_verified_evidence_a_model.py`. Fixture: `apps/dashboard/software/compare/fixtures.json`. Tests: `apps/dashboard/software/compare/test_e15_wp08_compare_software_releases_on_verified_evidence_a.py`.

The comparison surface is read-only and shared-plane: it consumes E13-10 API release documents and never touches a device or an installation (ADR 0002).

## 2. Shared plane and URL-safe routing

- Every compare route is on the **shared catalog plane** (`software_catalog`); tenant context is rejected with `tenant_context_on_shared_catalog` (E15-01 section 2).
- Releases are addressed exclusively by opaque handles: `swr_` plus 16 hex characters of SHA-256 over the catalog release ID. Raw IDs and PURLs never appear in the URL.
- UUID/MAC/email/long-hex handles are rejected as private URL values (`private_value_in_url`); malformed handles, single-handle pair paths, or identical `left`/`right` handles are contract errors.
- Query state is public taxonomy and handle selection only: `left`, `right`, `platform`, and `package_type` on `software-compare`; `platform` and `package_type` on `software-compare-pair`. Partial `left`-without-`right`, duplicate keys, unknown keys, and private keys/values are rejected. Pagination cursors remain in shell memory.

<!-- BEGIN ROUTE TABLE -->
| route | path | plane | tenant context | query state |
|---|---|---|---|---|
| `software-compare` | `/catalog/software/compare` | shared_catalog | forbidden | `left`, `package_type`, `platform`, `right` |
| `software-compare-pair` | `/catalog/software/compare/{left_handle}/{right_handle}` | shared_catalog | forbidden | `package_type`, `platform` |
<!-- END ROUTE TABLE -->

## 3. Native version semantics and incomparable values

- `left.version.raw` and `right.version.raw` are always preserved verbatim (`coerced: false`), including Debian epochs (`1:`), Debian/RPM tilde prereleases (`~rc1`), RPM post-release carets (`^git...`), PEP 440 `.dev` / `a` / `rc` / `.post` / `+local` segments, and SemVer prerelease and `+build` metadata.
- Cross-scheme comparisons (`deb` vs `semver`, `pep440` vs `semver`, `semver` vs `opaque`) are never coerced: they return `comparison_state: "incomparable"`, `comparable: false`, `ordering: null`, `outcome: "incomparable"`, `reason: "scheme_mismatch"`.
- Same-scheme ordering delegates strictly to `schemas/software-catalog/package-identifiers/versions.py` (`compare_versions`) via E13-10. No second ordering implementation exists in the dashboard.
- Opaque schemes (`opaque`, `brew`, `macos_bundle`) support exact raw equality only (`outcome: "equal_raw"` when raw strings match, `"incomparable"` otherwise, `comparable: false`).
- Releases declaring `version_state: "unparseable"` or failing native parsing return `comparison_state: "unparseable"`, `comparable: false`, `ordering: null`, `outcome: "incomparable"`.
- When two SemVer versions share precedence but differ in build metadata (e.g., `2.1.0+build.1` vs `2.1.0+build.2`), `ordering: 0` (`outcome: "equivalent"`) and `raw_differs: true` are both reported so raw strings are never collapsed.

## 4. Tracks, editions and products

- `track_comparison` compares `product_id`, `edition_id` and track labels without collapsing tracks:
  - `same_track`: same non-null `product_id` and same non-null `edition_id` (or explicit matching track label);
  - `different_tracks`: same `product_id`, differing `edition_id` (e.g. `Community` vs `Enterprise`, or `Community` vs unassigned `nightly`), `cross_track: true`;
  - `unassigned`: both releases have `edition_id: null` and no track label (`same_track: false` with an explicit caveat);
  - `different_products`: differing `product_id`, `cross_track: true`.
- Same raw version across two tracks (such as E13-10 `Community 2.1.0` vs `Enterprise 2.1.0`) reports `version_comparison.outcome: "equivalent"` alongside `track_comparison.cross_track: true` and an explicit caveat that version ordering does not imply cross-track upgrade compatibility.

## 5. Platform and package ecosystem comparison

- Each release keeps its package list unmerged across ecosystems (`deb`, `rpm`, `pep440`, `semver`, `opaque`) and architectures (`os`, `arch`).
- `platform` (`any`, `linux`, `macos`, `windows`) annotates package compatibility (`any` matches every requested platform) and summarizes `compatible`, `incompatible`, and `unknown` counts per side without dropping rows.
- `package_type` filters package rows to one PURL type and reports `filtered_out_packages` per side.
- `platform_comparison` reports `shared_ecosystems`, `left_only_ecosystems`, `right_only_ecosystems`, `shared_targets`, `left_only_targets`, `right_only_targets`, and `ecosystem_version_comparisons` using native package-ecosystem comparison where each side has an unambiguous package for that ecosystem.

## 6. Features, licenses and verified evidence

- **Features**: Feature metadata is normalized with statuses `verified`, `unverified`, `conflicting`, and `unknown`.
  - A `verified` feature requires a non-null `value` and at least one evidence edge with verified rights (`cleared` or `synthetic`).
  - An `unknown` feature must carry `value: null`.
  - A feature missing on one release is synthesized on that side with `present: false`, `status: "unknown"`, `value: null`, `evidence: []` and never inferred from the other release or edition.
  - When neither release records feature metadata, `feature_comparison.summary.state` is `"unknown"` with an explicit caveat.
- **Licenses**: Each side validates `license_claims` using the E13-10/E15-07 rules (`license_unknown`, `license_incompatible`, `redistribution_blocked`, rejecting claims whose stored flags disagree). `license_comparison.outcome` is `"incompatible"` if either side is incompatible, `"unknown"` if either side is unknown or has zero claims, `"matched"` when both resolve to the same SPDX expression, or `"changed"` when both resolve to different SPDX expressions.
- **Evidence and rights**: Every release, package, license claim, and verified feature must carry at least one evidence edge. Unpublishable `rights` outside `{"cleared", "synthetic", "unknown"}` fail closed (`SoftwareCompareModelError`). Missing `rights` default to `"unknown"` (`rights_verified: false`). `evidence_comparison.status` is `"verified"`, `"partial"`, or `"unverified"` with explicit caveats when any edge is unverified.

## 7. No installation counts or unit data

- Only catalog counts are exposed (`counts: "catalog_only"`, `collection: "software_catalog"`, `unit_data: "excluded"`).
- `assert_compare_safe` rejects `hosts_count`, `host_count`, `installed_count`, `installation_count`, `install_count`, `device_count`, any E13-10 unit/tenant/device/serial/install key (`CatalogLeakError`), any shell private key (`ShellSecurityError`), and any private identifier value in rendered strings (canonical `pkg:...` PURLs excepted).

## 8. States and WCAG 2.2 AA semantics

| State | Meaning | ARIA |
| --- | --- | --- |
| `loading` (< 1500 ms) / `slow` | request in flight | `status`, polite, busy |
| `ready` / `empty` | comparison loaded / selection empty | `status`, polite |
| `denied` | 401/402/403 | `alert`, assertive |
| `error` | 404/429/5xx/unknown | `alert`, assertive, `retryable` when canonical |

- Page `h1` "Compare software releases" (`software-compare-heading`), section `h2` (`compare-summary-heading`), detail `h3`.
- Table and list semantics (`role=table`, `role=list`/`listitem`), labelled regions, live regions (`status-region` polite, `alert-region` assertive), skip link first focusable, full keyboard set (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44 px targets, 640/1024 px breakpoints, non-color-only status.
- Target WCAG 2.2 AA criteria: 1.3.1, 1.4.3, 2.1.1, 2.1.2, 2.4.1, 2.4.3, 2.4.7, 2.4.11, 2.5.8, 3.3.7, and 4.1.3.

## 9. Input contract and fixture

Baseline catalog data comes from `services/api/catalog/software/fixtures.json`; `apps/dashboard/software/compare/fixtures.json` adds routing, query, state, comparison, and negative control cases.

<!-- BEGIN CASE TABLE -->
| case | group | expected |
|---|---|---|
| `compare-index` | routes | match=True, route=software-compare, handles=False |
| `compare-pair` | routes | match=True, route=software-compare-pair, handles=True |
| `trailing-slash` | routes | match=True, route=software-compare, handles=False |
| `uuid-in-path` | routes | error=private_value_in_url |
| `serial-in-path` | routes | error=contract |
| `one-handle-only` | routes | error=contract |
| `identical-pair` | routes | error=contract |
| `unknown` | routes | match=False |
| `empty-selection` | query_states | valid=True, canonical= |
| `valid-pair-query` | query_states | valid=True, canonical=left={left_handle}&right={right_handle} |
| `valid-pair-with-filters` | query_states | valid=True, canonical=left={left_handle}&package_type=deb&platform=linux&right={right_handle} |
| `valid-pair-route-filters` | query_states | valid=True, canonical=package_type=pypi&platform=macos |
| `partial-left-only` | query_states | error=contract |
| `identical-handles-query` | query_states | error=contract |
| `left-on-pair-route` | query_states | error=contract |
| `tenant-id` | query_states | error=private_value_in_url |
| `device-id` | query_states | error=private_value_in_url |
| `install-source` | query_states | error=private_value_in_url |
| `uuid-value` | query_states | error=private_value_in_url |
| `invalid-platform` | query_states | error=contract |
| `duplicate-key` | query_states | error=contract |
| `loading` | states | status=loading, aria_busy=True, politeness=polite |
| `slow` | states | status=slow, aria_busy=True, politeness=polite |
| `ready` | states | status=ready, aria_busy=False |
| `empty` | states | status=empty, aria_busy=False |
| `denied-403` | states | status=denied, code=UAD_AUTH_FORBIDDEN, retryable=False, politeness=assertive |
| `error-503` | states | status=error, code=UAD_DEPENDENCY_UNAVAILABLE, retryable=True, politeness=assertive |
| `error-404` | states | status=error, code=UAD_RESOURCE_NOT_FOUND, retryable=False |
| `unknown-problem` | states | status=error, code=UAD_UNKNOWN, retryable=False |
| `e13-10-community-vs-enterprise` | comparisons | comparison_state=comparable, outcome=equivalent, ordering=0, coerced=False, same_track=False, cross_track=True, track_status=different_tracks, license_outcome=incompatible, license_unknown=True, feature_state=unknown |
| `e13-10-community-vs-nightly` | comparisons | comparison_state=incomparable, outcome=incomparable, ordering=None, reason=scheme_mismatch, coerced=False, same_track=False, cross_track=True, track_status=different_tracks |
| `e13-10-platform-linux` | comparisons | left_compatible=3, left_incompatible=1, right_compatible=0, right_incompatible=1 |
| `e13-10-package-type-deb` | comparisons | left_packages=1, left_filtered_out=3, right_packages=0, right_filtered_out=1 |
| `semver-prerelease-vs-stable` | comparisons | comparison_state=comparable, outcome=older, ordering=-1, prerelease_involved=True, same_track=True, track_status=same_track, license_outcome=matched, evidence_status=verified |
| `semver-build-metadata-equivalent` | comparisons | comparison_state=comparable, outcome=equivalent, ordering=0, raw_differs=True, coerced=False, license_outcome=unknown, license_unknown=True |
| `distro-deb-epoch-and-tilde` | comparisons | comparison_state=comparable, outcome=older, ordering=-1, prerelease_involved=True, epoch_involved=True, same_track=True, shared_ecosystems=1 |
| `distro-rpm-tilde-vs-caret` | comparisons | comparison_state=comparable, outcome=older, ordering=-1, prerelease_involved=True, post_release_involved=True, same_track=True |
| `cross-scheme-incomparable` | comparisons | comparison_state=incomparable, outcome=incomparable, ordering=None, reason=scheme_mismatch, coerced=False, cross_track=True |
| `unknown-feature-and-license` | comparisons | comparison_state=comparable, outcome=older, ordering=-1, prerelease_involved=True, feature_state=partial, feature_same=1, feature_unknown=2, feature_unverified=1, license_outcome=unknown, license_unknown=True, evidence_status=partial |
| `unit-serial-rejected` | negative_cases | error=CatalogLeakError |
| `install-id-rejected` | negative_cases | error=CatalogLeakError |
| `hosts-count-rejected` | negative_cases | error=installation_count_exposed |
| `missing-evidence-rejected` | negative_cases | error=SoftwareCompareModelError |
| `unpublishable-rights-rejected` | negative_cases | error=SoftwareCompareModelError |
| `disagreeing-license-flags-rejected` | negative_cases | error=SoftwareCompareModelError |
<!-- END CASE TABLE -->

`load_fixture` requires `synthetic: true`, the E13-10 `api_fixture` reference, and non-empty uniquely identified case groups.

## 10. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/software/compare/
```

The suite covers API fixture availability, route matching and rejected URL values, query-state parsing and canonicalization, opaque handle stability, shared-plane tenant refusal, boundary states, native version semantics across `semver`, `pep440`, `deb`, `rpm`, and `opaque` (including prereleases, Debian epochs/tildes, RPM carets, build metadata, cross-scheme incomparability, and unparseable versions), track separation, platform/ecosystem comparison, unknown/missing/unverified features and licenses, evidence rights verification, fail-closed leak/count guards, accessibility semantics, fixture validation, and document/fixture sync.

## 11. Deferred

- No browser, DOM, or CSS rendering; visual contrast is measured when real UI components render.
- No live API calls: tests consume recorded E13-10 documents and synthetic compare fixtures.
- Native children #1123/#1124 own the planned `tests/fixtures/uad/e15/software/compare/` and `tests/contracts/uad/e15/software/compare/` paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 12. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E15-07 software browse: `docs/architecture/contracts/e15-07-software-browse.md`
- E13-10 software catalog API: `docs/architecture/contracts/e13-10-catalog-software.md`
- Software version comparator: `schemas/software-catalog/package-identifiers/versions.py`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
