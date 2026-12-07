# E15-02 Synthetic User Dashboard Home Overview Fixtures (`UAD-E15-WP02-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for [UAD-E15-WP02-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP02-T01-ST01.md) (#1111), verifying the home overview contract in `docs/architecture/contracts/e15-02-home-overview.md` against the parent `UAD-E15-WP02-T01` (#1087) implementation in `apps/dashboard/home/overview/`.

## Files

- `cases.json`: Canonical synthetic fixture dataset (`synthetic: true`, `synthetic_only: true`, `contains_real_pii_or_serials: false`) loadable via `overview_model.load_fixture` and covering:
  - Ready full tenant with explicit unverified fields (`version: null`, `installed_at: null`) and allowlisted display projections (stripping private unit fields such as `device_id`, `serial_number`, `raw_payload`, `enrollment_id`, and `tenant_id`).
  - True empty tenant (`status: "empty"`, `coverage: "complete"`, `freshness: "fresh"`, `count: 0`, `count_is_lower_bound: false`) distinguished from unknown coverage (`status: "unknown"`, `reason: "source_missing"` or `"refresh_time_unknown"`).
  - Partial data plus permission loss (`devices` partial with lower-bound count, `observations` denied with assertive alert live-region semantics, `coverage_summary.implied_full_inventory: false`), plus partial-and-stale combined with permission loss and all-sections-denied precedence.
  - Stale data (`refresh_age_seconds > 86400`), stale with partial sources, ready with partial sources, unknown refresh time (with and without records), loading/error states (mixed and uniform), and clock skew within the 60s tolerance window.
- `negative-controls.json`: Synthetic negative controls (`synthetic: true`, `synthetic_only: true`, `contains_real_pii_or_serials: false`) covering:
  - Tenant-scope fail-closed rejections (`tenant_scope_mismatch`) and per-section cross-tenant / missing-tenant record denials (`cross_tenant_record`, zero foreign identifier or display bleed).
  - Safe-announcement guards rejecting leaked `tenant_id`, email, MAC address, or UUID values in source strings (`identifier_in_message`, `private_value_in_message`).
  - Malformed payload and schema contract rejections (`OverviewContractError` for invalid UUIDs, timestamps, missing/extra sections or fields, `count < len(items)`, `reported > expected`, zero expected sources, future refresh times, negative/bool counts, and missing item fields).
  - Non-synthetic or malformed fixture rejection via `load_fixture` and coverage invariants ensuring zero records with missing sources or unknown refresh time are never reported as empty and `implied_full_inventory` is always `false`.

All tenant IDs, device IDs, serial numbers, source names, and payloads are strictly synthetic (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
