# E15-10 Synthetic Hardware Observation History Fixtures (`UAD-E15-WP10-T01-ST01`)

Synthetic-only offline test fixtures, expected outcomes, and negative controls for
[UAD-E15-WP10-T01-ST01](../../../../../../prompts/work-items/UAD-E15-WP10-T01-ST01.md) (#1127),
enforcing the contract in `docs/architecture/contracts/e15-10-history-hardware.md`
against `apps/dashboard/history/hardware/e15_wp10_present_hardware_fact_timeline_by_observed_time.py`.

## Files

- `cases.json`: Synthetic hardware observation history payloads, patches, route
  cases, boundary states, and expected-outcome assertions covering:
  - **Chronological observed-time ordering**: E14-08 deterministic total order
    (`observed_at ASC NULLS LAST, ingested_at ASC, source ASC, source_record_id ASC, attribute ASC, revision ASC, history_id ASC`).
  - **Late-arrival records**: out-of-order ingestion, delayed ingestion
    (`> 3600s`), `as_of` cutoff (`ingested_after_as_of`), exact `3600s` on-time
    boundary, and non-color-only `"Late arrival"` labels.
  - **Same-time observations**: explicit UTC offset normalization (`+02:00` to
    `Z`), non-coerced same-instant disagreements (`same_time_conflict`),
    same-instant agreements, multi-attribute same-instant records, and
    superseded revisions at the same instant.
  - **Unknown revisions & unresolved product matches**: explicit `null`
    `revision_id` / `revision_label` for unknown revisions (`unknown_revision`),
    and distinct `unresolved` candidate groups (`merged: false`,
    `unresolved_kept_distinct: true`) that never collapse into `resolved`.
  - **Expired evidence & lineage**: `expires_at <= now` withholding
    `raw_ref_id` (`null`), setting `raw_ref_status = "expired"` and
    `expired = true`, emitting `expired_evidence:<history_id>`, and preserving
    `collector_version`, `schema_version`, and `checksum`, plus `raw_ref_id: null`
    (`raw_ref_status = "none"`).
  - **Attributed facts, corrections, retractions, and unknown observed time**:
    revision 2 corrections and retractions preserving revision 1 and emitting
    explicit `diff` entries, explicit `unverified` observations, and
    `observed_at: null` records placed last without synthesis from `ingested_at`.
  - **Combined anomalous timeline, query filters, & fail-closed denials**:
    combined late + same-time + unknown-revision + unresolved-product + expired
    + unknown-time timeline, `attribute` / `late_only` query filters, empty
    timeline boundary, and revoked/expired/missing/mismatched membership, tenant,
    and selection denials returning `timeline: null` with zero stale data.
- `negative-controls.json`: Synthetic negative controls verifying:
  - **URL route security (`route_security`)**: rejection of UUID, MAC address,
    email, and private query-key URLs with `HardwareHistorySecurityError`
    (`private_value_in_url`).
  - **URL route contract (`route_contract`)**: rejection of unknown query keys,
    unsupported attributes, invalid `late_only`, duplicate keys, path traversal,
    wrong routes, non-opaque handles, URL schemes, fragments, and whitespace with
    `HardwareHistoryContractError`.
  - **Payload & model validation (`payload_validation`)**: fail-closed
    rejection of invalid memberships, empty/oversized `sources`, undeclared
    sources, unsupported attributes, naive or invalid timestamps, invalid
    record statuses, non-null unsupported values, non-scalar values, duplicate
    `history_id` or revision keys, invalid supersession targets/order/jumps,
    guessed/inconsistent `product_match` revisions, negative/bool thresholds,
    invalid `as_of`, and oversized record lists.
  - **Fixture loader validation (`fixture_validation`)**: rejection of
    non-synthetic (`synthetic: false`), incomplete, empty-group, duplicate-id,
    and invalid-JSON fixtures by `load_fixture()`.
  - **Privacy, redaction, & passive-only invariants
    (`denial_privacy_invariant`, `expired_evidence_redaction_invariant`,
    `passive_only_invariant`)**: structural checks that denied views leak zero
    stale timeline facts or tenant/raw identifiers, expired raw references are
    absent from serialized output, and passive-only capabilities remain strict.

All tenants, devices, selection handles, product/revision IDs, raw reference
tokens, sources, and timestamps are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
