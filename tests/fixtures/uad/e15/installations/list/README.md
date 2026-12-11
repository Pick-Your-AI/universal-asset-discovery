# E15-09 Synthetic Installed Software View Fixtures (`UAD-E15-WP09-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP09-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP09-T01-ST01.md) (#1125),
enforcing the contract in `docs/architecture/contracts/e15-09-installations-list.md`
against `apps/dashboard/installations/list/e15_wp09_render_device_scoped_observed_installations_and_model.py`
and `apps/dashboard/installations/list/e15_wp09_render_device_scoped_observed_installations_and_access.py`.

## Files

- `cases.json`: Synthetic device-scoped observed installation payloads, patches, and
  expected-outcome assertions covering:
  - **Synthetic package upgrade**: sequential snapshot upgrades (`1.0.0 -> 2.0.0 -> 2.1.0`),
    reinstall after an explicit uninstall (`1.0.0 -> uninstall -> 2.0.0`), and concurrent
    consistent upgrades across `osquery` and `fleet`, verifying `state: "observed"`,
    preserved `version.previous`, `version.upgraded: true`, `removed_at: null`, and
    `removal_implied: false`.
  - **Limited work profile**: personal (`user`), `work` (`visibility: "partial"`,
    `visibility_limit: "limited_work_profile"`), and `system` profile isolation, separate
    opaque `profile_key` and `installation_key` handles, `count_is_lower_bound: true`,
    `implied_full_inventory: false`, and non-removal under partial absence.
  - **Observation permission loss**: `osquery` permission revocation with prior observation,
    zero-sighting permission loss rendering `content.state: "denied"` (never `empty`),
    `visibility: "denied"` profile refusal to infer removal, prior-observed package marked
    `partial_visibility: true` with high uncertainty, and assertive ARIA alert semantics.
  - **Source conflicts & partial visibility**: concurrent `presence_conflict` (`unknown`,
    no coercion) and `version_conflict` (`observed`, `version.current: null`, all
    reported versions kept), stale and unknown-refresh sources, and explicit unverified
    `software_catalog` references.
  - **Explicit removal evidence**: explicit `uninstall` events and complete-coverage
    absence on complete profiles with `ok`/`granted` sources.
  - **Boundary states & fail-closed access denials**: `true-empty-device`, `loading`,
    `slow`, `error`, `revoked`, `expired`, `missing`, `tenant_mismatch`,
    `selection_mismatch`, `missing_scope`, and URL query filtering/pagination.
- `negative-controls.json`: Synthetic negative controls verifying:
  - **URL route security (`route_security`)**: rejection of device/tenant UUIDs, MAC
    addresses, emails, private query keys (`tenant_id`, `device_id`, `installation_id`,
    `serial`, `cursor`), and private tokens inside `q` with `InstallationsListSecurityError`.
  - **URL route contract (`route_contract`)**: rejection of non-opaque handles, extra
    segments, path traversal, URL schemes/fragments, unsupported filters/sorts/orders,
    out-of-range `page_size`, and duplicate parameters with `InstallationsListContractError`.
  - **Payload & model validation (`payload_validation`)**: fail-closed
    `InstallationsListSecurityError` on cross-tenant/cross-device items and
    `InstallationsListModelError` / `InstallationsListContractError` on invalid payloads,
    sources, profiles, sightings, catalog matches, and duplicate identities.
  - **Fixture loader validation (`fixture_validation`)**: rejection of non-synthetic,
    incomplete, duplicate-id, malformed-case, and invalid-JSON fixtures by `load_fixture()`.
  - **Removal evidence, denial privacy, and passive-only invariants**: explicit negative
    controls proving partial visibility, limited work profiles, permission loss, conflicts,
    and upgrades never imply removal, denied documents leak zero private identifiers, and
    rendered documents expose `read_only: true` with empty `actions`.

All tenants, devices, selection handles, profiles, software packages, and timestamps are
strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
