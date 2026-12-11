# E15-21 Synthetic UI Testing Fixtures (`UAD-E15-WP21-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, masked local fixture
snapshots, and negative controls for
[UAD-E15-WP21-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP21-T01-ST01.md) (#1181),
supporting [UAD-E15-WP21-T01](../../../../../../prompts/work-items/UAD-E15-WP21-T01.md) (#1154)
and enforcing `docs/architecture/contracts/e15-21-testing-journeys.md` against:

- `apps/dashboard/testing/journeys/e15_wp21_reusable_offline_dashboard_journeys_with_control_model.py`
- `apps/dashboard/testing/journeys/fixtures.json`

## Files

- `cases.json`: Synthetic-only reusable dashboard journeys, boundary threshold
  cases, masked snapshot test vectors, snapshot drift checks, tenant-switch and
  stale async fencing checks, browser coverage limit checks, and pinned masked
  snapshots covering:
  - **Six verified domains across three collections**: `inventory` (`user_data`),
    `catalog` hardware and software (`hardware_catalog`, `software_catalog`,
    `unit_data: "excluded"`), `history` (`user_data`), `consent` (`user_data`,
    passive vs compute separation), `access_denial` (`user_data`), and `export`
    (`user_data`, masked serials, CWE-1236 formula neutralization, receipt
    provenance), with zero live network calls and `workload_dispatch_count == 0`.
  - **Pending, slow, empty, denied, and error boundaries**: `loading` (`< 1500 ms`,
    `aria_busy: true`, `polite`), `slow` (`>= 1500 ms`, `aria_busy: true`, `polite`),
    `ready`, `empty`, `denied` (`401`/`402`/`403`, `assertive`, `alert-region`),
    and `error` (`400`/`404`/`422`/`429`/`500`/`503`, `assertive`, `alert-region`).
  - **Tenant switch isolation & stale async fencing**: `A -> B -> C` tenant
    switches purging `_private_cache`, clearing `selected_key` and `active_view`,
    incrementing `tenant_epoch` and `request_seq`, preserving `_shared_cache`,
    re-authorizing revoked tenant `C` fail closed, and discarding delayed async
    replies from stale epochs, superseded sequences, or mismatched tenants.
  - **Masked local fixture snapshots**: masking restricted unit/PII/tenant fields
    (`[MASKED]`), pagination cursors (`[CURSOR_MASKED]`), volatile timestamps
    (`[TIMESTAMP_MASKED]`), and inline UUID/email/MAC/private handles while
    stripping raw payloads and credentials (`raw_returned: false`) and verifying
    deterministic diffs via `compare_masked_snapshots` against `pinned_snapshots`.
  - **Preserved browser coverage limits**: 7 offline-exercised capabilities vs
    6 unexercised live-browser and assistive-device capabilities with
    `live_browser_verified: false` and `limits_preserved: true`.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior:
  - **Journey security & three-collections isolation**: tenant context on shared
    catalog (`tenant_context_on_shared_catalog`), unit-specific record in shared
    catalog (`unit_record_in_shared_catalog`), bundled passive/compute consent
    (`bundled_consent_forbidden`), collector principal on export
    (`collector_principal_forbidden`), misrepresented live-browser coverage
    (`browser_coverage_limit_misrepresented`), ambiguous/unknown error mappings
    (`ambiguous_error_mapping`, `unknown_error_code`).
  - **Snapshot masking leak controls**: unmasked restricted fields
    (`unmasked_restricted_field`), unmasked cursors (`unmasked_cursor_field`),
    raw payload / credential / inline UUID / email / MAC / private-handle leaks
    (`snapshot_private_leak_detected`).
  - **Tenant switch & stale async fencing controls**: discarded stale-epoch,
    superseded-seq, and mismatched-tenant async deliveries, plus invalid tenant
    UUID rejection.
  - **Contract validation & non-synthetic fixture controls**: invalid
    `elapsed_ms`, `no_active_view`, `unknown_tenant`, `invalid_clock_delta`,
    unsupported catalog/consent/export/journey actions, and rejection of
    non-synthetic or incomplete fixtures (`invalid_fixture`,
    `non_synthetic_fixture`).

All tenants, accounts, devices, serials, credentials, UUIDs, MAC/IP addresses,
emails, and timestamps are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
