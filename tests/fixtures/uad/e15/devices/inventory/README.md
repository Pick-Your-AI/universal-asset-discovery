# E15-03 Synthetic Device Inventory Fixtures (`UAD-E15-WP03-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E15-WP03-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP03-T01-ST01.md)
(#1113), enforcing the contract in `docs/architecture/contracts/e15-03-devices-inventory.md`
against `apps/dashboard/devices/inventory/e15_wp03_render_a_sortable_device_inventory_with_scope_an_model.py`
and `e15_wp03_render_a_sortable_device_inventory_with_scope_an_routes.py`.

## Files

- `cases.json`: Canonical synthetic fixtures (`"synthetic": true`, `"synthetic_only": true`,
  `"contains_real_pii_or_serials": false`) covering:
  - Two-source inventory (`fleet` and `osquery`) with verified agreement, conflicting
    `os_version` non-coercion, explicit `unmanaged` and `unknown` management statuses,
    `unobserved` and `offline` observation statuses, `unsupported` fields, stale-source
    partial provenance, sorting with nulls last, and source/management/provenance filtering.
  - Cross-tenant navigation (`tenant_a`, `tenant_b`, and unauthorized `tenant_c`) with
    shared display name disambiguated by tenant-scoped `selection_key`, verifying cache,
    cursor, and selection purge on tenant switch.
  - Empty filters (`no_matching_devices`, `can_clear_filters: true`, blank normalization,
    filter clearing) kept distinct from true empty tenant (`empty_tenant`) and unknown
    coverage (`coverage_unknown`).
  - Stale cursor recovery (`stale_cursor` with `recoverable: true`, `reset_to_first_page: true`,
    preserved query/selection, and `reset_stale_cursor` recovery) and multi-page keyset
    selection preservation (`preserved`, `preserved_off_page`, `filtered_out`).
- `negative-controls.json`: Synthetic negative controls verifying fail-closed rejection
  for stale, query-mismatched, tampered/malformed/wrong-secret, and cross-tenant cursors,
  foreign-tenant device records (`cross_tenant_record`), revoked/expired/missing
  membership and missing `tenant:read` scope, unsafe URLs/private query values, malformed
  payloads, non-synthetic fixture rejection, and passive-only / zero-private-identifier output.

All tenant IDs, device IDs, selection keys, names, timestamps, and test cursor secrets
are strictly synthetic placeholders (`"synthetic": true`, `"contains_real_pii_or_serials": false`).
