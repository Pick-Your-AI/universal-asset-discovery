# E15-12 Synthetic Source Attribution & Evidence Panel Fixtures (`UAD-E15-WP12-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP12-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP12-T01-ST01.md) (#1163),
supporting [UAD-E15-WP12-T01](../../../../../../prompts/work-items/UAD-E15-WP12-T01.md) (#1145)
and enforcing the contract in `docs/architecture/contracts/e15-12-evidence-source.md` against:

- `apps/dashboard/evidence/source/e15_wp12_show_source_observation_ingest_timestamps_confid_model.py`
- `apps/dashboard/evidence/source/fixtures.json`
- `apps/dashboard/devices/details/device_details_access.py`
- `apps/dashboard/architecture/shell/dashboard_security.py`
- `apps/dashboard/architecture/shell/dashboard_a11y.py`

## Files

- `cases.json`: Synthetic on-demand source evidence payloads, patches, URL-safe
  routes, boundary states, and expected-outcome assertions covering:
  - **On-demand disclosure & hidden raw excerpts**: collapsed by default
    (`panel=closed` / `on_demand=None`, `details: null`), expanded on demand
    (`panel=open` / `on_demand=True`), and stripping all restricted raw and
    unit-identity fields (`raw_excerpt`, `raw_payload`, `raw_value`, `raw_blob`,
    `ciphertext`, `payload_bytes`, `serial_number`, `unit_serial`, `mac_addr`,
    `ip_addr`, `hostname`, `device_id`, `email`, `username`, `account_id`) into
    `withheld_fields` with `raw_returned: false`, `raw_excerpt_hidden: true`,
    and `disposition: "redacted"`.
  - **Multiple sources (conflicts, ties, agreement, & query filters)**:
    disagreeing multi-source claims retaining all attributed values,
    `observed_at` / `ingested_at` / `recorded_at` timestamps, and explicit
    uncertainty labels without silent coercion (`display_value: null`,
    `conflict.coerced: false`, advisory `policy_decision`); full policy ties
    (`policy_tie`, `decided_by: "tie_break"`); 3-source authority arbitration
    with `?field=...&conflicts_only=true`; and agreeing verified sources
    (`conflict.status: "agreed"`).
  - **Inaccessible retention tombstones & expired raw evidence**: `raw_data`,
    `projected_history`, and `platform_backups` retention tombstones
    (`expired_ttl`, `expired_consent`, `accessible: false`) withholding
    `raw_ref_id` (and projected `value` for `projected_history`) while keeping
    `collector_version`, `schema_version`, and `payload_sha256` lineage intact;
    mixed tombstoned + active multi-source claims; and expired raw references
    (`expired_raw_evidence`).
  - **Authorized uncertainty & timestamps**: retention of `unverified_claim`,
    `unknown_confidence`, `imprecise_value`, `unknown_observed_time` (never
    synthesized from `ingested_at`), explicit `+02:00` offset normalization to
    UTC `Z`, `unresolved_catalog_match`, `unknown_revision`, `degraded_source`,
    and `unsupported_attribute`.
  - **Access denials & empty states**: `empty`, `revoked`, `expired`,
    `missing`, `null` membership, `missing_scope`, `tenant_mismatch`,
    `selection_mismatch`, and denied membership combined with tombstones and
    hidden raw excerpts, verifying fail-closed denial with `content.panel: null`
    and zero leaked identifiers or excerpts.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior:
  - **Route security (`route_security`)**: `EvidenceSecurityError` on UUID,
    MAC, email, long-hex path handles, private query keys (`tenant_id`,
    `device_id`, `serial`, `raw_payload`, `raw_value`, `raw_excerpt`,
    `include_raw`, `decrypt`, `execute`, `cursor`), and private values in
    query parameters.
  - **Route contract (`route_contract`)**: non-security `EvidenceContractError`
    on non-opaque handles, missing/extra path segments, path traversal,
    schemes/fragments/whitespace, duplicate/unknown query keys, and invalid
    `field` / `panel` / `conflicts_only` values.
  - **Payload & model validation (`payload_validation`)**: fail-closed
    `EvidenceSecurityError` on cross-tenant claims and `EvidenceContractError`
    on malformed payloads, naive timestamps, invalid tombstones/catalog matches,
    unknown fields, undeclared sources, duplicate claim IDs, unsupported
    confidence/precision, and out-of-range options.
  - **Fixture loader validation (`fixture_validation`)**: rejection of
    non-synthetic (`synthetic: false`), incomplete, duplicate-id, empty-group,
    and invalid-JSON fixtures by `load_fixture()`.
  - **Invariants (`denial_privacy_invariant`, `raw_redaction_invariant`,
    `passive_only_invariant`)**: structural checks that denied outputs leak
    zero tenant/claim/raw/tombstone data, authorized outputs never return raw
    excerpts or tombstoned/expired `raw_ref_id`s, and every rendered output
    enforces passive-only `user_data` boundaries with zero action keys.

All tenants, devices, selection handles, sources, claim IDs, digests,
tombstones, raw excerpts, and timestamps are strictly synthetic
(`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
