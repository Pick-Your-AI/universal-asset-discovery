# E15-04 Synthetic Device Details Fixtures (`UAD-E15-WP04-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP04-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP04-T01-ST01.md) (#1115),
enforcing the contract in `docs/architecture/contracts/e15-04-devices-details.md`
against `apps/dashboard/devices/details/device_details_model.py` and
`apps/dashboard/devices/details/device_details_access.py`.

## Files

- `cases.json`: Synthetic device-detail payloads, patches, and expected-outcome
  assertions covering:
  - **Missing, unknown, and evidenced hardware revision**: `unresolved` revision
    with `label: null` (`missing_revision`), `unknown` revision (`null` and
    explicit object forms yielding `unknown_revision`), and `evidenced` revision
    with explicit label (`resolved: true`).
  - **Conflicting sources & source-by-field provenance**: disagreeing `os_version`
    sources (`conflicting`, `display_value: null`, all attributed values kept
    without coercion to first or newest), mixed verified/unverified conflicts,
    `unverified` single/multi-source facts, `unsupported` platform fields, and
    distinction between unreported (`No source reported`) and source-returned
    null (`returned an unknown`) `unknown` fields.
  - **Combined missing-revision + conflicting-sources**: authorized render
    preserving all caveats, explicit fact counts, and
    `implied_full_inventory: false`.
  - **Source freshness & status caveats**: `fresh` vs `stale` boundary (`86400s`
    vs `> 86400s`), `unknown_refresh`, `partial_source`, `denied_source`,
    `error`, `loading`, and `unsupported` source summaries.
  - **Revoked & denied membership (zero stale content)**: `revoked`, `expired`,
    `missing`, and `null` memberships, `tenant_mismatch` (device and membership),
    `selection_mismatch`, and revoked membership combined with missing revision
    and conflicting sources, verifying fail-closed denial with
    `content.device: null`, assertive ARIA alert semantics, and zero stale facts
    or tenant/device identifiers.
- `negative-controls.json`: Synthetic negative controls verifying:
  - **URL route security (`route_security`)**: rejection of UUID, tenant UUID,
    MAC address, email, and private query-key URLs with
    `DeviceDetailsSecurityError`.
  - **URL route contract (`route_contract`)**: rejection of non-opaque handles,
    serial-like paths, extra segments, path traversal, non-private queries, and
    schemes/fragments/whitespace with `DeviceDetailsContractError`.
  - **Payload & model validation (`payload_validation`)**: fail-closed
    `DeviceDetailsModelError` / `DeviceDetailsContractError` for malformed
    payloads, undeclared sources, unknown fact fields, non-scalar values,
    unsupported value statuses, non-null unsupported values, malformed
    timestamps, invalid revision labels/statuses, invalid source records, and
    unsupported membership statuses.
  - **Fixture loader validation (`fixture_validation`)**: rejection of
    non-synthetic (`synthetic: false`), incomplete, duplicate-id, malformed-case,
    and invalid-JSON fixtures by `load_fixture()`.
  - **Passive-only & privacy invariants (`denial_privacy_invariant`,
    `passive_only_invariant`)**: structural checks that denied documents never
    expose stale device data or tenant IDs and rendered documents never expose
    unit identifiers or imperative device-control action keys.

All tenants, devices, selection handles, product IDs, sources, and timestamps are
strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
