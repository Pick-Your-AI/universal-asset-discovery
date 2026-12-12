# Hardware Catalog Ingestion (`UAD-E08-WP21-T01`)

- **Issue**: `#599` (`UAD-E08-WP21-T01`), Parent `#577` (`UAD-E08-WP21`), Subtask `#621` (`UAD-E08-WP21-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/catalog-ingestion/schema.v1.json`](../../../schemas/hardware-catalog/catalog-ingestion/schema.v1.json)
- **Implementation**: [`schemas/hardware-catalog/catalog-ingestion/e08_wp21_catalog_ingestion.py`](../../../schemas/hardware-catalog/catalog-ingestion/e08_wp21_catalog_ingestion.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/catalog-ingestion.json`](../../../tests/fixtures/uad/hardware-catalog/catalog-ingestion.json)
- **Tests**: [`schemas/hardware-catalog/catalog-ingestion/test_e08_wp21_catalog_ingestion.py`](../../../schemas/hardware-catalog/catalog-ingestion/test_e08_wp21_catalog_ingestion.py)
- **Dependencies**: Manufacturer catalog (`#527` / `UAD-E08-WP02-T01`), Hardware specifications (`#598` / `UAD-E08-WP20-T01`), ADR 0003 Decision 5A, and [`docs/architecture/three-collections.md`](../../architecture/three-collections.md).

## Core Invariants

1. **Pinned Snapshot Staging**: Every staged hardware source snapshot carries pinned retrieval metadata (`source_url`, `pinned_ref`, `retrieved_at`, `retrieval_method`), attribution (`source_id`, `issuer_id`, `claim_origin`, `attributed_by`), canonical SHA-256 `checksum`, supported `mapping_version` (`1.0.0`), and explicit `redistribution` policy (`redistribution_status`, `license_state`, `spdx_license`, `terms`).
2. **Quarantine Unapproved Or Invalid Rows**: Rows with `unknown` / `restricted` / `unapproved` redistribution status, `unknown_license` / `unapproved_proprietary` / `restricted_no_redistribution`, `cleared` rights missing `terms`, `checksum_mismatch`, `missing_pinned_retrieval`, `missing_attribution`, `schema_drift` (unsupported `mapping_version`), `malformed_snapshot`, `smbios_placeholder` (`To Be Filled By O.E.M.`, `Not Specified`, `Default string`), `invalid_spec_verification`, or `snapshot_id_conflict` stage as `quarantined` (`eligible: false`, `published: false`) and are refused promotion (`row_quarantined`).
3. **Deterministic Replay Leaves Product History Intact**: Re-staging an identical snapshot returns `duplicate_snapshot` (`idempotent: true`) without duplicating stage rows or mutating `product_history`. Legitimate changed snapshots with a new `snapshot_id`, `pinned_ref`, and `checksum` append `snapshot_update` entries to `product_history` while preserving prior revisions and snapshot lineage.
4. **Field-Level Snapshot Provenance**: Every accepted field on a promoted product (`manufacturer_id`, `model_slug`, `display_name`, `category`, `revisions.*`, `identifiers.*`, `specs.*`) carries an entry in `field_provenance` pointing to an eligible `snapshot_id`, `stage_id`, `source_id`, `pinned_ref`, `checksum`, `mapping_version`, `redistribution_status`, `license_state`, and `verification_state`.
5. **Explicit Unproven Specs & Unresolved Revisions**: `unverified` and `unknown` (`value: null`) specs remain explicit; `inferred` claims cannot assert `verified`; unresolved revisions retain `revision_status: "unresolved"` and `revision_label: null`.
6. **Collection Boundary & Zero Source Bytes**: `hardware_catalog` only (`forbidden_target_collection`). Unit serials, `device_uuid`, `tenant_id`, `user_id`, `observation_id`, `installation_id`, and non-PCI `device_id` fields are refused at any depth (`forbidden_unit_or_tenant_identifier`); structural 4-hex `device_id` inside a `pci` identifier is allowed. Raw source bytes and `publish_source_bytes: true` are refused (`unapproved_source_bytes_refused`), and `source_bytes_published` is always `false`.

## Input Contract

`HardwareCatalogIngestionStore.apply(operation)` accepts JSON-compatible operations targeting `target_collection: "hardware_catalog"` (optional on read-only queries `get_stage`, `get_product`, `verify_provenance`, `snapshot_catalog_state`):

| Operation | Required Input Fields | Optional Input Fields |
| --- | --- | --- |
| `stage_feed` | `feed: {feed_id, rows: [{row_id, snapshot_id, mapping_version, checksum, retrieval, attribution, redistribution, snapshot}]}` | `retrieval.retrieval_method`, `redistribution.spdx_license`, `redistribution.terms`, `snapshot.identifiers`, `snapshot.specs` |
| `promote_staged` | `stage_ids` (or `stage_id`), `promoted_by`, `promoted_at` | — |
| `get_stage` | `stage_id` | — |
| `get_product` | `product_id` | — |
| `verify_provenance` | `product_id` | — |
| `snapshot_catalog_state` | — | — |

Feed/operation refusal codes: `invalid_operation`, `unknown_operation`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unapproved_source_bytes_refused`, `malformed_feed`, `invalid_promote_shape`, `unknown_stage_id`, `unknown_product`.

Row-level refusal/quarantine codes: `malformed_row` (refused), `schema_drift`, `missing_pinned_retrieval`, `missing_attribution`, `unknown_redistribution_status`, `unapproved_license_state`, `cleared_rights_require_terms`, `checksum_mismatch`, `malformed_snapshot`, `smbios_placeholder`, `invalid_spec_verification`, `snapshot_id_conflict`, `row_quarantined` (on promote).

## Expected Output Shape

- **Accepted (`stage_feed`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "feed_id", "source_bytes_published": false, "row_results": [{row_id, snapshot_id, stage_id, status, idempotent, eligible, quarantine_reasons, source_bytes_published}], "summary": {staged_eligible, quarantined, duplicate_snapshot, refused}}`.
- **Accepted (`promote_staged`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "promoted": [{stage_id, snapshot_id, product_id, idempotent, history_length, source_bytes_published, product}], "refusals": [{stage_id, [snapshot_id], reason, [quarantine_reasons]}]}`.
- **Accepted (`get_stage` / `get_product`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "stage" | "product": <object conforming to schema.v1.json>}`.
- **Accepted (`verify_provenance`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "verification": {product_id, field_count, all_fields_linked_to_eligible_snapshot, unit_identifiers_present, source_bytes_published, snapshot_ids, history_length}}`.
- **Accepted (`snapshot_catalog_state`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "state": {staged_eligible_count, quarantined_count, product_count, total_history_entries, catalog_digest, document}}`.
- **Refused**: `{"disposition": "refused", "reason": "<refusal_code>", ["forbidden_fields": ["..."]]}`.

## Fixture Case Evidence and Dispositions (`tests/fixtures/uad/hardware-catalog/catalog-ingestion.json`)

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `HCI-001-VALID-FEED-STAGE` | Valid synthetic CPU (`B0`, unverified TDP) + GPU (`unresolved` rev, unknown boost) | `accepted` / `ok`, 2 `staged_eligible` | Pinned retrieval, attribution, SHA-256 checksum, mapping v1.0.0 verified. |
| `HCI-002-VALID-FEED-PROMOTE` | Promote `stage-0001` & `stage-0002` | `accepted` / `ok`, 2 promoted | Unproven specs (`unverified`/`unknown`) & unresolved rev preserved; field provenance linked. |
| `HCI-003-DUPLICATE-SNAPSHOT-REPLAY` | Replay identical `HCI-001` feed | `accepted` / `ok`, 2 `duplicate_snapshot` | Idempotent deterministic replay leaves `product_history` intact. |
| `HCI-004-CHANGED-FEED-STAGE-AND-PROMOTE` | Stage & promote `synth-cpu-a1` `B1` (75W TDP) | `staged_eligible` -> 1 promoted, history length 2 | Changed feed appends `snapshot_update` while keeping `B0` and earlier lineage. |
| `HCI-005-UNKNOWN-LICENSE-QUARANTINED` | Synthetic NIC row with `unknown` redistribution & `unknown_license` | `accepted` / `ok`, 1 `quarantined` | Unknown redistribution/license quarantined and unpublished. |
| `HCI-006-UNAPPROVED-PROPRIETARY-AND-MISSING-TERMS-QUARANTINED` | `unapproved_proprietary` row + `cleared` row missing `terms` | `accepted` / `ok`, 2 `quarantined` | Unapproved license & cleared-without-terms quarantined. |
| `HCI-007-PROMOTE-QUARANTINED-REFUSED` | `promote_staged` on `stage-0004`..`stage-0006` | `accepted` / `ok`, 0 promoted, 3 `row_quarantined` | Quarantined rows never enter `hardware_catalog.products`. |
| `HCI-008-MALFORMED-FEED-EMPTY-ROWS-REFUSED` | `stage_feed` with `rows: []` | `refused` / `malformed_feed` | Malformed empty feeds rejected at feed level. |
| `HCI-009-MALFORMED-ROW-MISSING-FIELDS-QUARANTINED` | Row missing `pinned_ref`, `attribution` fields, and `category` | `accepted` / `ok`, 1 `quarantined` | `malformed_snapshot`, `missing_attribution`, `missing_pinned_retrieval` enforced. |
| `HCI-010-CHECKSUM-MISMATCH-QUARANTINED` | Row with wrong 64-hex `checksum` | `accepted` / `ok`, 1 `quarantined` | `checksum_mismatch` quarantined. |
| `HCI-011-SCHEMA-DRIFT-MAPPING-VERSION-QUARANTINED` | Row with `mapping_version: "2.0.0"` | `accepted` / `ok`, 1 `quarantined` | `schema_drift` quarantined. |
| `HCI-012-SNAPSHOT-ID-CONFLICT-QUARANTINED` | Reuse `snap-synth-cpu-a1-b0` with mutated payload | `accepted` / `ok`, 1 `quarantined` (`snapshot_id_conflict`) | Mutated replay of existing `snapshot_id` blocked; product intact. |
| `HCI-013-SMBIOS-PLACEHOLDER-QUARANTINED` | SMBIOS product `"To Be Filled By O.E.M."` | `accepted` / `ok`, 1 `quarantined` (`smbios_placeholder`) | SMBIOS placeholders rejected from catalog. |
| `HCI-014-UNPROVEN-SPEC-VALIDATION-QUARANTINED` | `unknown` spec with `value: 95`; `inferred` claim marked `verified` | `accepted` / `ok`, 2 `quarantined` (`invalid_spec_verification`) | Unproven specs cannot invent values or self-verify. |
| `HCI-015-RAW-SOURCE-BYTES-REFUSED` | Feed carrying `raw_source_bytes` and `publish_source_bytes: true` | `refused` / `unapproved_source_bytes_refused` | Unapproved source bytes never admitted or published. |
| `HCI-016-UNIT-SERIAL-AND-OBSERVATION-REFUSED` | Nested `unit_serial`, `device_uuid`, `tenant_id`, `observation_id` | `refused` / `forbidden_unit_or_tenant_identifier` | Zero unit/tenant/observation data in `hardware_catalog`. |
| `HCI-017-FORBIDDEN-TARGET-COLLECTION-REFUSED` | Operation targeting `user_data` | `refused` / `forbidden_target_collection` | `hardware_catalog` collection boundary enforced. |
| `HCI-018-PCI-STRUCTURAL-DEVICE-ID-ALLOWED-AND-PROVENANCE-VERIFIED` | Structural 4-hex PCI `device_id` staged, promoted, and audited | `accepted` / `ok`, `all_fields_linked_to_eligible_snapshot: true` | Structural PCI ID permitted; all accepted fields trace to eligible snapshot. |

## Traceability to Acceptance Criteria & Testing Requirements

| Criterion / Testing Requirement | Artifact Evidence | Verification |
| --- | --- | --- |
| Deterministic replay leaves product history intact; all accepted fields point to eligible source snapshot; imports contain no unit identifiers | `HCI-001`..`HCI-004`, `HCI-016`, `HCI-018`; `test_deterministic_replay_identical_across_stores`, `test_all_accepted_fields_point_to_eligible_snapshot`, `test_unit_identifiers_rejected_at_any_depth_while_pci_device_id_allowed` | `PYTHONPATH=packages python3 -B -m pytest -p no:cacheprovider -q schemas/hardware-catalog/catalog-ingestion/` |
| Spec names exact input contract, expected output shape, and evidence/disposition for `catalog-ingestion.json` | Input Contract, Expected Output Shape, and 18-row evidence table above | `test_spec_doc_covers_all_fixture_cases` |
| Implementation or versioned contract passes named fixture cases | `tests/fixtures/uad/hardware-catalog/catalog-ingestion.json` (18 cases) | `test_e08_wp21_catalog_ingestion_fixture_cases` |
| Testing requirements: valid, changed, malformed, unknown-license synthetic feeds plus duplicated snapshot replay | `HCI-001`..`HCI-011`; `test_valid_changed_malformed_unknown_license_and_replay_lifecycle` | `test_e08_wp21_catalog_ingestion.py` |
