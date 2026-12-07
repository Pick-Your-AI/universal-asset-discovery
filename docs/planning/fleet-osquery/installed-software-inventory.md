# Installed software inventory

Status: Phase 2 versioned contract and offline replay collector for `UAD-E09-WP07-T01` ([#654](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/654)) and `UAD-E09-WP07-T01-ST01` ([#676](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/676)). Parent `UAD-E09-WP07` ([#633](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/633)); depends on `UAD-E09-WP03-T01` ([#650](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/650)), `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)), and `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)).

This contract reads permitted source package and application metadata through a documented, versioned interface covering **source, ecosystem, package identity, installed version (with explicit epoch handling), and architecture** without collecting user file paths. Execution is strictly Phase 2 (after the Phase 1 passive inventory gate) and replays only synthetic mock Fleet REST responses and recorded osquery evidence — no production endpoints, host scans, elevated privileges, or arbitrary SQL/command execution.

- Implementation: `collectors/fleet/installed-software-inventory/e09_wp07_installed_software_inventory.py`
- Notice: `collectors/fleet/installed-software-inventory/NOTICE.md`
- Fixture: `tests/fixtures/uad/fleet-osquery/installed-software-inventory.json`
- Tests: `collectors/fleet/installed-software-inventory/test_e09_wp07_installed_software_inventory.py`

## 1. Upstream pins and license separation

| Item | Pin | Evidence |
| --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/planning/fleet-osquery/fleet-api-integration.md` |
| osquery | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), `docs/planning/fleet-osquery/osquery-integration.md` |
| License expression | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)` | `third-party/notices/upstream-review.md`, `collectors/fleet/installed-software-inventory/NOTICE.md` |
| Vendored upstream source | `false` (`selected_route: null`) | `VENDORS_UPSTREAM_SOURCE = False`, `SELECTED_LICENSE_ROUTE = None` |

No upstream Fleet or osquery source code is copied or vendored into this deliverable.

## 2. Fail-closed gates and privacy boundaries

1. **Phase 1 gate (`phase1_gate_required`)**: `request.phase1_passed` must be `true`. Phase 2 installed-software inventory never executes before the Phase 1 passive inventory gate passes.
2. **Tenant, category & scope gate (`rejected_unapproved_tenant`, `rejected_unapproved_category`, `rejected_org_scope`)**: `request.tenant_id` must belong to `approved_tenants`, `request.collection_category` must equal `"installed_software_inventory"` (compute participation or other categories are refused), and Fleet REST `org_id` / `team_ids` must match `/me` and host metadata.
3. **Version, edition, OS & permission gates**:
   - `osquery_version` must equal `"5.14.1"` and `fleet_version` must equal `"fleet-v4.62.0"`, else `not-yet-verified`.
   - Verified runtime OSes are `linux`, `macos`, and `windows`. Mobile OSes (`android`, `ios`, `ipados`) and OS-incompatible osquery tables fail closed as `unsupported_for_os`; unverified OSes (e.g., `freebsd`) return `not-yet-verified`.
   - `recorded-osquery` requires `permission_scope == "unprivileged"`; elevated scopes or TCC/permission denials return `os_permission_limited`.
   - `mock-fleet-rest` allows only `GET /api/v1/fleet/hosts/{id}`, `GET /api/v1/fleet/software/versions`, and `GET /api/v1/fleet/software/titles` with an `api_only` Observer identity (`rejected_non_readonly_identity` otherwise). Non-`GET` methods and write/live-query/script/enroll paths fail pre-wire as `prohibited_write`. Team filters on `fleet_edition == "free"` or HTTP `402` return `rejected_edition_gated`. HTTP `3xx` redirects fail closed as `rejected_redirect`; duplicate cursors fail closed as `rejected_duplicate_cursor`.
4. **No user file paths (`rejected_restricted_column`, `accepted_partial`, `rejected_unexpected_result`)**:
   - SQL queries requesting path or secret columns (`path`, `install_location`, `install_source`, `installed_paths`, `bundle_path`, `user_home`, `username`, `uid`, `environment`, `hardware_serial`, `board_serial`, `identifying_number`, `uninstall_string`, etc.) are rejected pre-execution with `rejected_restricted_column`.
   - Recorded payloads carrying auxiliary user-path or credential fields (`installed_paths`, `path`, `install_location`, `username`, `token`, etc.) strip those fields before normalization, emit only the dropped field **names** in `dropped_fields` (never values), and mark `disposition = "accepted_partial"`.
   - Core identity/version/architecture values that themselves contain user filesystem paths (`/Users/...`, `/home/...`, `~/...`, `C:\Users\...`) fail closed with `rejected_unexpected_result`.
5. **Distinguishing source ecosystems & epoch preservation**:
   - `source` and canonical `ecosystem` (`rpm`, `deb`, `flatpak`, `macos_bundle`, `windows_program`, `msi`, `brew`, `pep440`, `unknown`) are always preserved. Same-name packages across ecosystems (e.g., `example-studio` in `rpm_packages` vs `flatpak_packages`) receive distinct `ecosystem`, `package_identity`, and `installation_key` values and are never collapsed.
   - Explicit RPM/DEB epochs (`1:3.0.13-1.el9` vs `2:3.0.13-1.el9` vs omitted epoch `3.0.13-1.el9`) remain distinct (`epoch` preserves `int` when explicit and `null` when omitted without inventing `0`). `compare_installed_versions` orders within the same ecosystem by epoch first and refuses cross-ecosystem comparison.
6. **Missing architecture never guessed**:
   - Missing, `null`, or empty `arch`/`architecture` stays `architecture: null` (`field_status["architecture"]` in `{"omitted", "null", "empty"}`) with `quality_state: "partial"`. Host OS/CPU architecture is never inferred onto packages.
7. **Partial reads never mark software absent**:
   - Empty reads (`accepted_empty`, `completeness: "empty"`), partial reads (`accepted_partial`, `completeness: "partial"`, such as mid-pagination `503`/`403` or `has_next_results: true` truncation), and failed reads (`completeness: "failed"`) always set `absence_inferred: false`.
   - `reconcile_prior_inventory` preserves all previously observed installations whenever `completeness != "complete"` or `disposition != "accepted"`, and preserves installations from other ecosystems even on a complete single-ecosystem read.

## 3. Capability surface

Generated from `e09_wp07_installed_software_inventory.render_capability_table()`:

<!-- BEGIN CAPABILITY TABLE -->
| capability | value |
|---|---|
| `phase` | phase_2_passive_inventory |
| `requires_phase1_gate` | true |
| `read_only` | true |
| `collects_user_file_paths` | false |
| `partial_read_marks_absent` | false |
| `fleet_pin` | `fleet-v4.62.0` |
| `osquery_pin` | `5.14.1` |
| `supported_ecosystems` | `brew`, `deb`, `flatpak`, `macos_bundle`, `msi`, `pep440`, `rpm`, `windows_program` |
| `verified_oses` | linux, macos, windows |
| `unsupported_oses` | android, ios, ipados |
| `osquery_tables` | `deb_packages`, `rpm_packages`, `apps`, `programs` |
| `fleet_endpoints` | `GET /api/v1/fleet/hosts/{id}`, `GET /api/v1/fleet/software/versions`, `GET /api/v1/fleet/software/titles` |
| `max_rows` | 1000 |
<!-- END CAPABILITY TABLE -->

## 4. Input contract (`installed-software-inventory.json`)

`e09_wp07_installed_software_inventory.validate_fixture` validates the fixture and fails closed with `SoftwareInventoryError` on unknown fields, version drift, capability mismatch, duplicate IDs, invalid absence expectations, or missing coverage tags:

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `description` | string | non-empty synthetic fixture description |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `license` | object | `{"expression": "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary AND (Apache-2.0 OR GPL-2.0-only)", "selected_route": null, "vendored_upstream_source": false}` |
| `capabilities` | object | must match `e09_wp07_installed_software_inventory.capabilities()` |
| `approved_tenants` | array | non-empty list of approved synthetic tenant IDs |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].kind` | string | `recorded-osquery` or `mock-fleet-rest` |
| `cases[].request` | object | `{tenant_id, collection_category, phase1_passed, os, ...}` plus `query`/`osquery_version`/`permission_scope` or `method`/`path`/`fleet_version`/`fleet_edition`/`org_id` |
| `cases[].recorded` | any | synthetic recorded osquery or mock Fleet REST payload; never executed |
| `cases[].expected` | object | `{disposition, completeness, absence_inferred, record_count, dropped_fields, records}` with `absence_inferred == false` on any non-complete read and `len(records) == record_count` |
| `cases[].tags` | array | controlled tags covering `same-name-rpm-flatpak`, `epoch-difference`, `per-user-path-bait-query`, `per-user-path-bait-payload`, `per-user-path-bait-identity`, `missing-architecture`, `partial-read`, `empty-read`, `phase1-gate`, `tenant-scope`, `edition-gate`, `os-gate`, `version-pin`, `permission-denied`, `prohibited-write`, `disallowed-query`, `duplicate-cursor`, and `software-catalog-split` |

## 5. Expected output shape and three-collection separation

`collect` returns an `InventoryResult` containing:

- `case_id`, `kind`, `disposition`, `completeness` (`"complete"`, `"partial"`, `"empty"`, `"failed"`), `absence_inferred` (`bool`), `records`, `dropped_fields`, `partial_failures`, `incompatible_fields`, `requests_made`, `pages_consumed`, and `detail`.
- Each normalized record in `records` carries `collection_target` (`"user_data"` for host-bound installations; `"software_catalog"` for host-free `/api/v1/fleet/software/versions` and `/titles`), `source`, `ecosystem`, `package_identity`, `name`, `package_id`, `installed_version`, `version_components` (`epoch`, `epoch_explicit`, `version`, `release`, `revision`, `bundle_version`), `architecture` (`str | null`), `publisher`, `installation_key`, `field_status`, `quality_state` (`"observed"` or `"partial"`), and sanitized `raw_sanitized`.
- `build_observations` wraps `user_data` records into `schemas/observations/v1.json` envelopes (`catalog_id: null`, `match_confidence: null`, `source_record_id: "fleet-software:<ecosystem>:<installation_key>"`) and skips `software_catalog` records. `build_catalog_candidates` emits only `software_catalog` records without device or tenant identifiers.

## 6. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/installed-software-inventory.json`:

<!-- BEGIN CASE TABLE -->
| case | kind | OS | disposition | completeness | absence inferred | records | dropped fields |
|---|---|---|---|---|---|---|---|
| `same-name-rpm-and-flatpak-host` | mock-fleet-rest | linux | `accepted` | `complete` | false | 2 | none |
| `rpm-versions-differing-by-epoch` | recorded-osquery | linux | `accepted` | `complete` | false | 3 | none |
| `deb-versions-differing-by-epoch` | recorded-osquery | linux | `accepted` | `complete` | false | 2 | none |
| `per-user-path-bait-sql-apps` | recorded-osquery | macos | `rejected_restricted_column` | `failed` | false | 0 | none |
| `per-user-path-bait-sql-programs` | recorded-osquery | windows | `rejected_restricted_column` | `failed` | false | 0 | none |
| `per-user-path-bait-payload-stripped` | mock-fleet-rest | macos | `accepted_partial` | `complete` | false | 1 | `installed_paths`, `path`, `token`, `username` |
| `per-user-path-bait-in-identity` | recorded-osquery | linux | `rejected_unexpected_result` | `failed` | false | 0 | none |
| `missing-architecture-windows-programs` | recorded-osquery | windows | `accepted_partial` | `complete` | false | 1 | none |
| `missing-architecture-null-vs-all-deb` | recorded-osquery | linux | `accepted_partial` | `complete` | false | 2 | none |
| `partial-read-mid-pagination-503` | mock-fleet-rest | linux | `accepted_partial` | `partial` | false | 1 | none |
| `partial-read-truncated-cursor` | mock-fleet-rest | linux | `accepted_partial` | `partial` | false | 1 | none |
| `empty-read-never-marks-absent` | recorded-osquery | linux | `accepted_empty` | `empty` | false | 0 | none |
| `phase1-gate-not-passed` | recorded-osquery | linux | `phase1_gate_required` | `failed` | false | 0 | none |
| `unapproved-tenant-rejected` | recorded-osquery | linux | `rejected_unapproved_tenant` | `failed` | false | 0 | none |
| `org-scope-mismatch-rejected` | mock-fleet-rest | linux | `rejected_org_scope` | `failed` | false | 0 | none |
| `fleet-edition-gated-team-filter` | mock-fleet-rest | linux | `rejected_edition_gated` | `failed` | false | 0 | none |
| `os-gate-deb-on-macos` | recorded-osquery | macos | `unsupported_for_os` | `failed` | false | 0 | none |
| `os-gate-mobile-ios` | recorded-osquery | ios | `unsupported_for_os` | `failed` | false | 0 | none |
| `os-gate-unverified-freebsd` | recorded-osquery | freebsd | `not-yet-verified` | `failed` | false | 0 | none |
| `version-pin-mismatch` | recorded-osquery | linux | `not-yet-verified` | `failed` | false | 0 | none |
| `permission-denied-privileged-scope` | recorded-osquery | macos | `os_permission_limited` | `failed` | false | 0 | none |
| `permission-denied-fleet-403` | mock-fleet-rest | linux | `rejected_permission` | `failed` | false | 0 | none |
| `prohibited-write-live-query` | mock-fleet-rest | linux | `prohibited_write` | `failed` | false | 0 | none |
| `disallowed-wildcard-query` | recorded-osquery | linux | `rejected_query_shape` | `failed` | false | 0 | none |
| `duplicate-cursor-rejected` | mock-fleet-rest | linux | `rejected_duplicate_cursor` | `failed` | false | 0 | none |
| `software-catalog-global-versions` | mock-fleet-rest | any | `accepted` | `complete` | false | 2 | none |
<!-- END CASE TABLE -->

## 7. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 61e0a631a8603b13544b2266df0b1776c446d6a2f20f5fa326018e12a4458cd6
<!-- END FIXTURE DIGEST -->

Verify locally (offline):

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```

## 8. References

- Fleet `fleet-v4.62.0`: https://github.com/fleetdm/fleet/tree/fleet-v4.62.0
- osquery `5.14.1`: https://github.com/osquery/osquery/tree/5.14.1/specs
- Repository contracts: `docs/architecture/three-collections.md`, `docs/adrs/0002-passive-source-contract.md`, `schemas/observations/v1.json`, `docs/planning/fleet-osquery/fleet-api-integration.md`, `docs/planning/fleet-osquery/osquery-integration.md`, `docs/planning/fleet-osquery/query-pack-architecture.md`.
