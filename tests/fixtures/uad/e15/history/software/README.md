# E15-11 Synthetic Software Observation History Fixtures (`UAD-E15-WP11-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP11-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP11-T01-ST01.md) (#1161),
supporting [UAD-E15-WP11-T01](../../../../../../prompts/work-items/UAD-E15-WP11-T01.md) (#1096)
and enforcing `docs/architecture/contracts/e15-11-history-software.md` against:

- `apps/dashboard/history/software/e15_wp11_present_software_install_sighting_change_history.py`
- `apps/dashboard/history/software/fixtures.json`

## Files

- `cases.json`: Synthetic-only golden history scenarios, route/query-filter cases,
  and boundary-state cases compatible with `model.load_fixture(...)`, covering:
  - **Chronological ordering and non-continuous state**: deterministic
    `observed_at ASC NULLS LAST, ingested_at ASC, ...` ordering with
    `continuous_state_assumed: false` and explicit `version_changed` /
    `complete_snapshot_absence` transitions.
  - **Synthetic reinstalls and confirmed removals**: explicit `uninstall` receipts
    and verified `complete` snapshot absences on `complete` profiles with
    `ok`/`granted` sources confirming removal, followed by episode-incrementing
    `reinstalled` sightings (including multi-episode cycles) that preserve prior
    confirmed removals.
  - **Partial snapshot gaps and unknown coverage**: `partial` snapshot gaps,
    `limited_work_profile` visibility limits, `permission_lost` revoked/denied
    sources, and `unverified` removal claims all staying `coverage_unknown`
    (`removal_confirmed: false`, `removal_implied: false`), with later present
    sightings labeled `reobserved_after_gap` (`prior_gap_unconfirmed: true`)
    without inventing an uninstall/reinstall cycle.
  - **Duplicate source and same-time claims**: matching same-source sightings
    at the same UTC instant preserved in deterministic order as
    `duplicate_source_sighting` without inflating `distinct_source_count`,
    contrasted with multi-source `corroborated_sighting` agreement,
    `same_time_presence_conflict`, and `same_time_version_conflict` retained
    without coercion.
  - **Late arrivals, revisions, evidence expiry, catalog matches, and unknown time**:
    `Late arrival` labels (`out_of_order_ingestion`, `delayed_ingestion`,
    `ingested_after_as_of`), `corrected` and `retracted` superseding revisions,
    expired evidence withholding `raw_ref_id` while keeping lineage,
    `unresolved` catalog candidates kept distinct (`merged: false`), and null
    `observed_at` placed last without synthesizing from `ingested_at`.
  - **Access denials, URL safety, boundary states, and passive WCAG semantics**:
    `revoked`, `expired`, `missing`, `tenant_mismatch`, and `selection_mismatch`
    denials returning `timeline: null` with assertive ARIA alerts and zero
    identifier bleed, opaque `dev_` route handles, and read-only passive
    capabilities.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior:
  - **Route security and contract rejections**: `SoftwareHistorySecurityError` on
    UUID/MAC/email path segments and private query keys (`tenant_id`,
    `device_id`, `installation_id`, `serial`, `udid`), and
    `SoftwareHistoryContractError` on traversal, schemes, fragments, bad handles,
    duplicate/unknown query keys, and invalid filter values.
  - **Cross-tenant and cross-device record isolation**:
    `SoftwareHistorySecurityError` when a record inside an authorized device
    payload belongs to another tenant or another device.
  - **Payload, supersession, and catalog validation**: `SoftwareHistoryContractError`
    (and `InstallationsListContractError` for shared membership checks) on
    malformed memberships, sources, profiles, timestamps, sighting fields,
    non-monotonic or cross-record supersessions, invalid catalog match states,
    and negative/boolean `late_threshold_seconds`.
  - **Fixture validation and privacy/passive invariants**: `load_fixture`
    rejecting non-synthetic or malformed fixtures, plus explicit verification of
    zero raw UUID/evidence bleed on denials and zero action keys on authorized
    views.

All tenants, devices, profiles, software packages, snapshots, identifiers,
UUIDs, and timestamps are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
