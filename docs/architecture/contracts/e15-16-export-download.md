# E15-16 - Dashboard Tenant-Scoped Bounded Export Contract

Status: Accepted initial contract for `UAD-E15-WP16-T01` ([#1149](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1149))

Parent: `UAD-E15-WP16` ([#1133](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1133)) - native children: fixtures [#1171](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1171), contract verification [#1172](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1172). Builds on E15-01 (dashboard shell), E13-01 (API planes & boundaries), E13-03 (authorization policy), E13-20 (trusted tenant scope & bounded exports), E14-12 (raw observations), E14-14 (retention policy), and E07-15 (`services/api/user-data/user-data-export/`).

## 1. Purpose and scope

This contract defines the tenant-scoped, bounded dashboard export download flow on the private user/device plane (`user_data`): selectable fields, unconditional masking of restricted fields, spreadsheet formula injection neutralization (CWE-1236), explicit warnings, row and byte size caps, fail-closed revocation/actor-scope enforcement, and verifiable receipt provenance.

Implementation: `apps/dashboard/export/download/e15_wp16_provide_tenant_scoped_bounded_export_with_warnin.py`. Fixture: `apps/dashboard/export/download/fixtures.json`. Tests: `apps/dashboard/export/download/test_e15_wp16_provide_tenant_scoped_bounded_export_with_warnin.py`.

Export generation is strictly passive (`capabilities: {"read_only": true, "passive_only": true, "compute_opt_in_required": true, "raw_export_allowed": false, "synchronous_collector_execution": false, "actions": []}`): downloading projected inventory or observation records never triggers collector execution, synchronous raw decryption, or compute workloads, and never shares unit-specific records into `hardware_catalog` or `software_catalog` (ADR 0001, ADR 0002, three-collections invariant).

## 2. Private plane, actor scope, and zero cross-tenant sharing

- **Route & URL-safe state:** `/privacy/exports` on `private_user_device` (`user_data`), matching E15-01. URL query parameters are strictly limited to `dataset`, `format`, `fields`, and `max_rows`. Private keys (`tenant_id`, `device_id`, `export_id`, `receipt_id`, `cursor`, `serial`, `email`, `token`, `secret`, `raw_payload`) and private values (UUIDs, MACs, emails, long hex, opaque `dev_`/`tnt_`/`exp_` handles, `key:value` private tokens) are rejected fail-closed.
- **Session-bound tenant context:** Active `tenant_id` comes exclusively from the authenticated session (`ActorScope`), never from URL parameters or client overrides (`tenant_override_rejected`). Cross-tenant records inside an export input fail closed (`cross_tenant_record`). Cross-tenant export job lookups return the identical `404 UAD_RESOURCE_NOT_FOUND` boundary (`export_not_found`) as missing jobs so existence cannot be probed.
- **Principal, scope, and membership checks:** Only `interactive_user` principals with an `active` membership matching `actor.tenant_id`, the `privacy:export` scope, and an allowed `(role, purpose)` pair may request or download exports (`PURPOSE_ALLOWED_ROLES`: `inventory_view` -> all roles; `troubleshooting` -> `owner`/`admin`/`operator`; `asset_audit` -> `owner`/`admin`; `account_support` -> `owner`/`member`). Collector principals (`collector_service`) are always denied (`403 UAD_AUTH_FORBIDDEN`, `collector_principal_forbidden`).
- **Actor visibility:** `member` actors export only devices they are associated with (`associated_account_ids`) and their own/device-level records (`principal_id`/`owner_subject_id`), omitting non-associated devices (`devices_not_visible_to_requester`) and other principals' records (`other_principal_records`) with explicit warnings and omission counts.
- **Tenant switching (`swap_tenant`) & epoch fencing:** Switching tenants bumps `tenant_epoch` and `request_seq`, purges `_private_cache` and in-memory cursors, and discards delayed async responses from prior epochs/tenants (`receive_async_export`).

## 3. Revoked, invalidated, and expired exports

- **Request-to-download re-authorization:** `ExportDownloadController.download_export` re-checks `ActorScope` at download time. If membership was revoked/expired or role/scope was downgraded after `request_export`, the job transitions to `failed_access_revoked` and download refuses fail-closed (`403`, `export_access_revoked`) with zero exported rows or bytes.
- **Revoked and invalidated export jobs:** Explicitly revoked exports (`revoke_export`, `state = "revoked"`) and exports invalidated by privacy deletion cascades (`invalidate_exports_for_record`, `state = "invalidated"`) fail closed (`403`, `export_revoked` / `export_invalidated`) with zero payload bytes and an assertive ARIA alert.
- **Expired exports:** Exports with `expires_at <= now` fail closed (`403`, `export_expired`).

## 4. Field selection, restricted-field masking, and raw/credential stripping

- **Allowlisted field selection:** `validate_field_selection` enforces dataset-scoped allowlists, non-empty selection (`>= 1` field), `<= 24` fields, and zero duplicates.
- **Forbidden raw and credential fields:** Selecting `raw_payload`, `raw_value`, `raw_excerpt`, `raw_blob`, `ciphertext`, `payload_bytes`, `password`, `secret`, `token`, `api_key`, `private_key`, `credential`, `authorization`, `session_id`, or `tenant_id` fails closed (`forbidden_field_selection`). When present on source records, those keys are stripped before projection (`withheld_fields`, `raw_returned: false`, omissions `credential_fields_stripped` and `raw_payload_digest_only`).
- **Masking restricted fields:** Restricted fields (`unit_identifier`, `network`, `personal` classes) are always masked in download rows with `[MASKED]`, added to `masked_fields`, and surfaced via the `restricted_fields_masked` notice.
- **Retention tombstones:** Records carrying `retention_tombstone.accessible = false` (E14-14) are omitted from download rows (`omissions["retention_tombstoned"]`) with warning `retention_tombstones_omitted`.

<!-- BEGIN FIELD TABLE -->
| field | label | classification | restricted | datasets |
|---|---|---|---|---|
| `selection_key` | Device handle | `core` | no | devices, installations, observations |
| `display_name` | Display name | `core` | no | devices, installations |
| `platform` | Platform | `core` | no | devices, installations |
| `os_version` | OS version | `inventory` | no | devices |
| `vendor` | Vendor | `inventory` | no | devices, installations |
| `model` | Model | `inventory` | no | devices |
| `board_revision` | Board revision | `inventory` | no | devices |
| `status` | Status | `core` | no | devices, observations |
| `management` | Management | `inventory` | no | devices |
| `last_seen_at` | Last seen | `core` | no | devices |
| `observation_id` | Observation ID | `core` | no | observations |
| `category` | Category | `inventory` | no | observations |
| `normalized_value` | Normalized value | `inventory` | no | observations |
| `software_name` | Software name | `inventory` | no | installations |
| `software_version` | Software version | `inventory` | no | installations |
| `package_type` | Package type | `inventory` | no | installations |
| `profile_kind` | Profile kind | `inventory` | no | installations |
| `notes` | Notes | `inventory` | no | devices, installations, observations |
| `source_id` | Source ID | `provenance` | no | devices, installations, observations |
| `source_record_id` | Source record ID | `provenance` | no | devices, installations, observations |
| `observed_at` | Observed at | `provenance` | no | devices, installations, observations |
| `ingested_at` | Ingested at | `provenance` | no | devices, installations, observations |
| `collector_version` | Collector version | `provenance` | no | devices, installations, observations |
| `schema_version` | Schema version | `provenance` | no | devices, installations, observations |
| `payload_sha256` | Payload SHA-256 | `provenance` | no | devices, installations, observations |
| `confidence_tier` | Confidence tier | `provenance` | no | devices, installations, observations |
| `verification_state` | Verification state | `provenance` | no | devices, installations, observations |
| `catalog_id` | Catalog ID | `provenance` | no | devices, installations, observations |
| `match_confidence` | Match confidence | `provenance` | no | devices, installations, observations |
| `serial_number` | Serial number | `unit_identifier` | masked (`[MASKED]`) | devices, observations |
| `unit_serial` | Unit serial | `unit_identifier` | masked (`[MASKED]`) | devices, observations |
| `device_uuid` | Device UUID | `unit_identifier` | masked (`[MASKED]`) | devices, installations, observations |
| `udid` | UDID | `unit_identifier` | masked (`[MASKED]`) | devices |
| `enrollment_id` | Enrollment ID | `unit_identifier` | masked (`[MASKED]`) | devices |
| `hostname` | Hostname | `network` | masked (`[MASKED]`) | devices, observations |
| `ip_address` | IP address | `network` | masked (`[MASKED]`) | devices, observations |
| `mac_address` | MAC address | `network` | masked (`[MASKED]`) | devices, observations |
| `local_username` | Local username | `personal` | masked (`[MASKED]`) | devices, installations |
| `email` | Email | `personal` | masked (`[MASKED]`) | devices, installations |
| `account_id` | Account ID | `personal` | masked (`[MASKED]`) | devices, installations, observations |
<!-- END FIELD TABLE -->

## 5. Spreadsheet formula neutralization (CWE-1236)

- Every string field value whose value (or whitespace-trimmed leading value, or any line inside a multiline value) begins with `=`, `+`, `-`, `@`, `\t` (`0x09`), `\r` (`0x0D`), or `\n` (`0x0A`) is neutralized via `neutralize_spreadsheet_value` by prefixing a single quote `'` before serialization.
- Neutralized cells increment `formula_cells_neutralized` in `receipt_provenance` and emit the explicit `formula_values_neutralized` warning.

## 6. Bounded size caps and warnings

- **Row & byte caps:** `validate_export_bounds` enforces `1 <= max_rows <= HARD_ROW_CAP (10000)` (default `500`) and `64 <= max_bytes <= HARD_BYTE_CAP (5242880)` (default `262144`). Out-of-range values fail closed (`export_bound_exceeded`).
- **Deterministic truncation:** When candidate records exceed `max_rows` or serialized bytes exceed `max_bytes`, rows are trimmed deterministically from the end until both bounds hold, `counts.truncated = true`, omissions record `truncated_at_row_cap` / `truncated_at_byte_cap`, and explicit non-color-only warnings are emitted.

<!-- BEGIN WARNING TABLE -->
| code | severity | label | icon |
|---|---|---|---|
| `restricted_fields_masked` | `notice` | Notice: Restricted fields masked | `mask-shield` |
| `formula_values_neutralized` | `warning` | Warning: Spreadsheet formulas neutralized | `formula-guard` |
| `truncated_at_row_cap` | `warning` | Warning: Row cap reached | `bound-cap` |
| `truncated_at_byte_cap` | `warning` | Warning: Size cap reached | `size-cap` |
| `unverified_records_included` | `notice` | Notice: Unverified claims present | `unverified-badge` |
| `other_principal_records_omitted` | `notice` | Notice: Other principal records omitted | `scope-filter` |
| `retention_tombstones_omitted` | `notice` | Notice: Retention tombstones omitted | `retention-tombstone` |
| `raw_and_credentials_stripped` | `notice` | Notice: Raw payloads and credentials stripped | `digest-only` |
<!-- END WARNING TABLE -->

## 7. Receipt provenance, timestamps, and verification

- Every completed export includes `receipt_provenance`: `contract_version`, `export_id`, `receipt_id`, `plane`, `collection`, `tenant_id`, `requested_by`, `actor_role`, `purpose`, `dataset`, `format`, `selected_fields`, `masked_fields`, `withheld_fields`, `raw_returned: false`, `formula_cells_neutralized`, `requested_at`, `generated_at`, `expires_at` (all UTC `Z`), `counts`, `omissions`, `warnings`, `source_receipts`, `audit_correlation_id`, `body_sha256`, `payload_sha256`, and `manifest_sha256`.
- `source_receipts` preserves per-record `selection_key`, `source_id`, `source_record_id`, `observed_at` (nullable; `null` stays `observed_time_status = "unknown"` and is never synthesized from `ingested_at`), `ingested_at`, `collector_version`, `schema_version`, `payload_sha256`, `confidence_tier`, `verification_state` (unverified tiers are never upgraded to `verified`), `catalog_id`, and `match_confidence`.
- Explicit timezone offsets (such as `+02:00`) are normalized to UTC `Z`; naive timestamps fail closed (`invalid_timestamp`).
- `verify_export_receipt(bundle)` recomputes `body_sha256`, `payload_sha256`, `manifest_sha256`, row counts, and byte bounds.

## 8. Boundary states and WCAG 2.2 AA semantics

<!-- BEGIN BOUNDARY TABLE -->
| state | input | boundary | politeness | aria_busy |
|---|---|---|---|---|
| `loading` | loading=True, elapsed_ms=400 | loading | polite | True |
| `slow` | loading=True, elapsed_ms=1500 | slow | polite | True |
| `ready` | http_status=200, exported_rows=1 | ready | polite | False |
| `empty` | http_status=200, exported_rows=0 | empty | polite | False |
| `denied-403` | membership=revoked / missing scope / revoked export | denied | assertive | False |
| `error-503` | http_status=503, code=UAD_DEPENDENCY_UNAVAILABLE | error | assertive | False |
| `error-400` | http_status=400, code=UAD_REQ_INVALID_FORMAT | error | assertive | False |
<!-- END BOUNDARY TABLE -->

- Landmarks (`banner`, `navigation`, `main#main-content`, `contentinfo`), skip link (`#main-content`), live regions (`status-region` polite, `alert-region` assertive), keyboard navigation (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Escape`), 44 px targets, 640/1024 px breakpoints, and non-color-only warning badges follow E15-01.

## 9. Synthetic fixture coverage

Export cases in `apps/dashboard/export/download/fixtures.json`:
- `admin-masked-restricted-and-formulas-csv`
- `member-actor-scope-omits-other-principal`
- `size-cap-row-and-byte-truncation`
- `explicit-offset-and-null-observed-at`

URL and boundary cases in `apps/dashboard/export/download/fixtures.json`:
- `valid-default-export-url`, `valid-custom-fields-json-url`, `forbidden-tenant-id-in-url`, `forbidden-export-id-in-url`, `forbidden-cursor-in-url`, `private-uuid-in-fields-url`, `path-traversal-rejected`
- `loading-state`, `slow-state`, `ready-state`, `empty-state`, `denied-revoked-membership`, `denied-revoked-export`, `error-503-boundary`, `error-400-boundary`

## 10. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q apps/dashboard/export/download/
```

## 11. Deferred

- No browser, DOM, or CSS rendering; contrast is measured on real components later.
- No live API calls or real file downloads: the module consumes synthetic payloads offline.
- Native children [#1171](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1171) and [#1172](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1172) own the planned `tests/fixtures/uad/e15/export/download/` and `tests/contracts/uad/e15/export/download/` artifact paths.
- `project/platform-matrix.yaml` remains `not-yet-verified`.

## 12. References

- E15-01 shell: `docs/architecture/contracts/e15-01-architecture-shell.md`
- E13-01 API contracts: `docs/architecture/contracts/e13-01-architecture-contracts.md`
- E13-03 authorization policy: `docs/architecture/contracts/e13-03-auth-policy.md`
- E13-20 tenant isolation: `docs/architecture/contracts/e13-20-isolation-tenant.md`
- E14-14 retention policy: `docs/architecture/contracts/e14-14-retention-policy.md`
- Three collections: `docs/architecture/three-collections.md`
- Passive source contract: `docs/adrs/0002-passive-source-contract.md`
- WCAG 2.2: https://www.w3.org/TR/WCAG22/
- WAI-ARIA 1.2: https://www.w3.org/TR/wai-aria-1.2/
