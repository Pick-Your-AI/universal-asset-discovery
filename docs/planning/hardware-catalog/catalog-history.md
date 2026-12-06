# Hardware Catalog History Specification (`UAD-E08-WP27-T01`)

- **Issue**: `#605` (`UAD-E08-WP27-T01`), Parent `#583` (`UAD-E08-WP27`), Subtask `#627` (`UAD-E08-WP27-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/catalog-history/schema.v1.json`](../../../schemas/hardware-catalog/catalog-history/schema.v1.json)
- **Implementation**: [`schemas/hardware-catalog/catalog-history/e08_wp27_catalog_history.py`](../../../schemas/hardware-catalog/catalog-history/e08_wp27_catalog_history.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/catalog-history.json`](../../../tests/fixtures/uad/hardware-catalog/catalog-history.json)
- **Tests**: [`schemas/hardware-catalog/catalog-history/test_e08_wp27_catalog_history.py`](../../../schemas/hardware-catalog/catalog-history/test_e08_wp27_catalog_history.py)
- **Dependencies**: Catalog deduplication (`#602` / `UAD-E08-WP24-T01`), Catalog corrections (`#603` / `UAD-E08-WP25-T01`), and [`docs/architecture/three-collections.md`](../../architecture/three-collections.md).

## Core Invariants

1. **Append-Only Immutable Transition Ledger**: Every product and revision lifecycle change (`register`, `spec_update`, `correction`, `transition`, `merge`, `unmerge`, `supersede`, `publish`) appends an immutable `history_event` carrying monotonic `seq`, `event_id`, `subject_version`, `snapshot_id`, `effective_at`, `ingested_at`, `provenance`, and explicit licensing metadata. Earlier events are never mutated or deleted.
2. **Effective Time vs. Ingest Time (Bitemporal Semantics)**:
   - **`effective_at` (valid time)**: When the catalog fact, specification revision, merge, unmerge, or correction took effect for the hardware product or revision. Late-arriving vendor errata or specification updates may carry an `effective_at` earlier than already-ingested future-dated events, provided `effective_at` does not precede the subject's initial registration (`effective_before_creation`).
   - **`ingested_at` (transaction time)**: When `hardware_catalog` accepted and persisted the transition into the append-only ledger. `ingested_at` is monotonically non-decreasing across ledger appends (`ingest_time_regression` refused).
   - **Time-travel reconstruction**: Folding events filtered by `event.ingested_at <= as_of_ingest` (defaulting to latest if omitted) and `event.effective_at <= as_of_effective`, ordered deterministically by `(effective_at, ingested_at, seq)`, reconstructs the exact accepted state as known at any historical instant—including before vs. after a late specification update arrived.
3. **Referential Resolvability of Historical Catalog IDs**: Historical product IDs, revision IDs, and `snapshot_id` values remain resolvable (`resolve_id`) across corrections, deprecations, retractions, supersessions, merges, and unmerges. Active merges return both the preserved `historical_record` and the resolved `redirect_chain` / `canonical_id`; unmerges restore direct canonical resolution while keeping merge/unmerge audit events intact.
4. **Canonical Snapshot Comparison**: `compare_snapshots` reconstructs two canonical bitemporal snapshots (`left` and `right`), computes canonical SHA-256 `catalog_digest` hashes, and reports `equal`, `added_subjects`, `removed_subjects`, and field/spec-level `changed_subjects`.
5. **Explicit Unproven Specs, Revision Status, Licensing States & No Source Bytes**: `unverified` and `unknown` (`value: null`) specs remain explicit; `inferred` claims cannot assert `verified` (`invalid_spec_verification`); `unresolved` revisions retain `revision_label: null` (`invalid_revision_state`). Publishing requires approved `license_state` and `redistribution_status` (`cleared` with non-empty `terms`, or `synthetic`), refusing `unapproved_license_state` otherwise. Raw source bytes and `publish_source_bytes: true` are refused (`unapproved_source_bytes`), and `source_bytes_published` is always `false`.
6. **Collection Boundary (`hardware_catalog` only)**: Non-`hardware_catalog` targets (`forbidden_target_collection`), unit serials, `device_uuid`, `tenant_id`, `user_id`, `observation_id`, `installation_id`, and non-PCI `device_id` fields are refused at any depth (`forbidden_unit_or_tenant_identifier`), and SMBIOS placeholders (`To Be Filled By O.E.M.`, `Not Specified`, `Default string`) are refused (`smbios_placeholder`).

## Input Contract

`HardwareCatalogHistoryStore.apply(operation)` accepts JSON-compatible operations targeting `target_collection: "hardware_catalog"` (optional on read-only queries `as_of_view`, `resolve_id`, `compare_snapshots`, `get_history`):

| Operation | Required Input Fields | Optional Input Fields |
| --- | --- | --- |
| `register_product` | `target_collection`, `subject_id`, `manufacturer_id`, `display_name`, `category`, `snapshot_id`, `effective_at`, `ingested_at`, `license_state`, `redistribution_status`, `provenance` | `spdx_license`, `terms`, `published`, `identifiers`, `aliases`, `specs`, `event_id` |
| `register_revision` | `target_collection`, `subject_id`, `product_id`, `revision_status`, `revision_label`, `snapshot_id`, `effective_at`, `ingested_at`, `license_state`, `redistribution_status`, `provenance` | `display_name`, `spdx_license`, `terms`, `published`, `identifiers`, `specs`, `event_id` |
| `spec_update` | `target_collection`, `subject_id`, `snapshot_id`, `effective_at`, `ingested_at`, `provenance`, `specs` | `expected_version`, `license_state`, `redistribution_status`, `spdx_license`, `terms`, `reason`, `supersedes_event_id`, `event_id` |
| `correct` | `target_collection`, `subject_id`, `snapshot_id`, `effective_at`, `ingested_at`, `provenance`, `reason_code`, `reason`, `changes` | `expected_version`, `supersedes_event_id`, `event_id` |
| `transition` | `target_collection`, `subject_id`, `to_state`, `snapshot_id`, `effective_at`, `ingested_at`, `provenance` | `from_state`, `expected_version`, `reason`, `event_id` |
| `merge` | `target_collection`, `subject_id`, `target_id`, `merge_id`, `snapshot_id`, `effective_at`, `ingested_at`, `reason`, `provenance` | `expected_version`, `event_id` |
| `unmerge` | `target_collection`, `subject_id`, `merge_id`, `snapshot_id`, `effective_at`, `ingested_at`, `reason`, `provenance` | `expected_version`, `event_id` |
| `supersede` | `target_collection`, `subject_id`, `replaced_by`, `snapshot_id`, `effective_at`, `ingested_at`, `reason`, `provenance` | `expected_version`, `event_id` |
| `publish` | `target_collection`, `subject_id`, `snapshot_id`, `effective_at`, `ingested_at`, `provenance` | `expected_version`, `event_id` |
| `as_of_view` | `effective_at` (required when `subject_id` omitted) | `subject_id`, `effective_at`, `ingested_at` |
| `resolve_id` | `catalog_id` | `lookup_type` (`"subject"` \| `"snapshot"`), `effective_at`, `ingested_at` |
| `compare_snapshots` | `left: {effective_at, ingested_at?}`, `right: {effective_at, ingested_at?}` | `subject_ids` |
| `get_history` | — | `subject_id` |

Refusal codes: `invalid_operation_shape`, `unknown_operation`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unapproved_source_bytes`, `invalid_timestamp`, `ingest_time_regression`, `effective_before_creation`, `missing_provenance`, `duplicate_event_id`, `duplicate_subject`, `unknown_subject`, `unknown_product`, `unknown_snapshot`, `not_yet_effective`, `stale_version`, `invalid_license_state`, `unapproved_license_state`, `invalid_spec_verification`, `invalid_revision_state`, `smbios_placeholder`, `invalid_transition`, `incompatible_subject_kind`, `redirect_cycle`, `already_merged`, `not_merged`, `merge_id_mismatch`.

## Expected Output Shape

- **Write operations (`register_product`, `register_revision`, `spec_update`, `correct`, `transition`, `merge`, `unmerge`, `supersede`, `publish`)**:
  `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "event": <history_event>}`.
- **`as_of_view` (single `subject_id`)**:
  `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "subject_id", "as_of_effective", "as_of_ingest", "view": <subject_state>, "canonical_id", "redirect_chain", "folded_version", "ledger_version", "applied_event_count", "applied_event_ids"}`.
- **`as_of_view` (full catalog snapshot)**:
  `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "snapshot": <canonical_snapshot>}`.
- **`resolve_id` (`subject`)**:
  `{"disposition": "accepted", "reason": "ok" | "not_yet_effective", "collection": "hardware_catalog", "source_bytes_published": false, "lookup_type": "subject", "catalog_id", "resolvable", "exists_at_as_of", "known_in_ledger", "as_of_effective", "as_of_ingest", ["status", "canonical_id", "redirect_chain", "historical_record", "canonical_record"]}`.
- **`resolve_id` (`snapshot`)**:
  `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "lookup_type": "snapshot", "catalog_id", "resolvable": true, "snapshot_id", "subject_ids", "events"}`.
- **`compare_snapshots`**:
  `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "equal", "left_digest", "right_digest", "added_subjects", "removed_subjects", "changed_subjects", "left_snapshot", "right_snapshot"}`.
- **`get_history`**:
  `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "event_count", "events"}`.
- **Refused**:
  `{"disposition": "refused", "reason": "<refusal_code>", ["forbidden_fields" | "expected_version" | "current_version" | "subject_id" | "unknown_fields"]}`.

## Fixture Case Evidence and Dispositions (`tests/fixtures/uad/hardware-catalog/catalog-history.json`)

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `HCH-001-REGISTER-PRODUCT-AND-REVISION` | Register synthetic CPU product + evidenced `B0` + `unresolved` revision, then `resolve_id` | `accepted` / `ok` (`version: 1`, `resolvable: true`, `revision_label: null`) | Products & revisions versioned; unproven specs & unresolved revisions explicit |
| `HCH-002-LATE-SPECIFICATION-UPDATE-BITEMPORAL` | Register (`180 W unverified`), March boost update, late Feb 1 TDP errata (`200 W verified` ingested Apr 1), query `as_of` & `compare_snapshots` | `accepted` / `ok`, pre-errata `180 W`, post-errata `200 W`, `equal: false` | Effective vs. ingest bitemporal replay & snapshot diff verified |
| `HCH-003-MERGE-AND-UNMERGE-WITH-SNAPSHOT-COMPARE` | Merge `synth-nic-dup -> synth-nic-canon`, resolve during merge, unmerge, resolve after unmerge, compare snapshots | `merged` (`redirect_chain` len 2) -> `active` (`redirect_chain: []`), `equal: false` | Merge/unmerge preserves historical IDs & canonical diff |
| `HCH-004-CORRECTION-WITHOUT-MUTATING-HISTORY` | Correct display name (`expected_version: 1`), query `as_of` before/after, inspect `get_history` | `accepted` / `ok` (`v2`), Jan 20 typo preserved in `v1` & `events[0]` | Corrections append without mutating immutable lineage |
| `HCH-005-LIFECYCLE-TRANSITION-AND-SUPERSESSION` | Transition `active -> deprecated`, supersede old SSD by new SKU, resolve Jan 15 & Mar 10 | `active` -> `superseded` (`superseded_by: synth-ssd-new`), both `resolvable: true` | Historical IDs remain referentially resolvable across lifecycle transitions |
| `HCH-006-SNAPSHOT-ID-REFERENTIAL-RESOLUTION` | Resolve `snap-synth-b1-lookup` and missing `snap-synth-missing` | `accepted` / `ok` (`subject_ids`), then `refused` / `unknown_snapshot` | Snapshot IDs trace directly to emitted subjects & events |
| `HCH-007-REDIRECT-CYCLE-AND-INVALID-UNMERGE-REFUSED` | Self-merge, 3-node cycle `A -> B -> C -> A`, unmerge non-merged, wrong `merge_id` | `redirect_cycle`, `not_merged`, `merge_id_mismatch` | Direct/transitive redirect cycles and invalid unmerges refused |
| `HCH-008-STALE-VERSION-AND-INVALID-TRANSITION-REFUSED` | Stale `expected_version: 1` when `current_version: 2`; wrong `from_state: "active"` | `refused` / `stale_version`, `refused` / `invalid_transition` | Optimistic concurrency & state-machine transition guards |
| `HCH-009-TEMPORAL-GUARDS-INGEST-REGRESSION-AND-EFFECTIVE-BEFORE-CREATION` | `ingested_at` earlier than prior ingest; `effective_at` before registration | `refused` / `ingest_time_regression`, `refused` / `effective_before_creation` | Monotonic transaction time & valid-time lower-bound enforced |
| `HCH-010-UNPROVEN-SPECS-AND-REVISION-STATUS-EXPLICIT` | `unknown` spec with `value: 95`; `inferred` claim marked `verified`; `unresolved` rev with label | `invalid_spec_verification`, `invalid_spec_verification`, `invalid_revision_state` | Unproven specs & unresolved revisions cannot invent values |
| `HCH-011-UNAPPROVED-LICENSE-AND-SOURCE-BYTES-REFUSED` | Publish `unknown_license`, correct to `rights_cleared_cc0` with terms then publish, inject `raw_source_bytes` | `unapproved_license_state` -> `accepted` (`publish`), `unapproved_source_bytes` | Licensing gate & zero source-byte publication enforced |
| `HCH-012-COLLECTION-BOUNDARY-AND-UNIT-KEYS-REFUSED` | `user_data` target, nested `unit_serial`/`tenant_id`/`observation_id`, structural PCI `device_id` | `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `accepted` | `hardware_catalog` collection boundary & PCI exemption enforced |
| `HCH-013-SMBIOS-PLACEHOLDER-AND-UNKNOWN-SUBJECT-REFUSED` | `"To Be Filled By O.E.M."`, revision on missing product, `resolve_id` on missing subject | `smbios_placeholder`, `unknown_product`, `unknown_subject` | Placeholder & referential existence checks enforced |
| `HCH-014-IMMUTABLE-LEDGER-AND-MALFORMED-OPS-REFUSED` | `delete_entry` op, invalid timestamp, missing provenance | `unknown_operation`, `invalid_timestamp`, `missing_provenance` | Append-only immutability & input validation enforced |

## Traceability to Acceptance Criteria & Testing Requirements

| Criterion / Testing Requirement | Artifact Evidence | Verification |
| --- | --- | --- |
| Historical catalog IDs remain referentially resolvable; time travel reconstructs previous accepted state | `HCH-001`..`HCH-006`; `test_historical_ids_remain_resolvable_and_time_travel`, `test_snapshot_id_resolution_and_not_yet_effective` | `PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/catalog-history/` |
| Spec names exact input contract, expected output shape, and evidence/disposition for `catalog-history.json` | Input Contract, Expected Output Shape, and 14-row evidence table above | `test_spec_doc_covers_all_fixture_cases` |
| Implementation or versioned contract passes named fixture cases | `tests/fixtures/uad/hardware-catalog/catalog-history.json` (14 cases) | `test_e08_wp27_catalog_history_fixture_cases` |
| Testing requirements: replay late specification update, merge and unmerge, then compare two canonical as-of snapshots | `HCH-002`, `HCH-003`; `test_late_spec_update_merge_unmerge_and_compare_snapshots` | `test_e08_wp27_catalog_history.py` |
