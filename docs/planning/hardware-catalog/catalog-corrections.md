# Hardware Catalog Corrections Specification (`UAD-E08-WP25-T01`)

- **Issue**: `#603` (`UAD-E08-WP25-T01`), Parent `#581` (`UAD-E08-WP25`), Subtask `#625` (`UAD-E08-WP25-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Importable Package**: [`packages/uad_hardware_catalog_corrections/`](../../../packages/uad_hardware_catalog_corrections/README.md) (`e08_wp25_catalog_corrections.py`)
- **Pointer Location (work item path)**: [`packages/hardware-matching/catalog-corrections/README.md`](../../../packages/hardware-matching/catalog-corrections/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/uad/hardware-catalog/catalog-corrections.json`](../../../tests/fixtures/uad/hardware-catalog/catalog-corrections.json)
- **Dependencies**: hardware specifications (`#598`).

## Core Invariants

1. **Scoped, Peer-Reviewed Corrections With Immutable Lineage**: correction events target a single `(subject_id, scope, attribute)` slot and follow `propose_correction` -> `review_correction` -> `apply_correction`. Applying a correction appends a new claim version (`version = expected_version + 1`) linked via `supersedes_claim_id` and `created_by_correction_id`; prior immutable claim snapshots are never mutated in place.
2. **Synthetic Authority Roles & Two-Person Review**: `catalog_viewer` (read-only), `catalog_contributor` (propose only), `catalog_reviewer` (peer-review, apply, publish), and `catalog_steward` (peer-review, apply, publish, rollback). Direct application without approval is refused (`peer_review_required`), self-approval is refused (`self_review_forbidden`), and non-steward rollback is refused (`insufficient_authority`).
3. **Optimistic Concurrency & Safe Concurrent Failure**: every correction carries `expected_version`. Stale proposals, concurrent approvals whose `expected_version` falls behind `current_version`, concurrent `apply_correction` races, and non-head rollbacks are refused safely with `stale_correction_version` without corrupting active claims or lineage.
4. **Contradictory Revised Sources & Date Regression Guards**: disagreeing `revised_sources` bundles or unaddressed active verified claims from independent sources for the same `(subject_id, scope, attribute)` are refused (`contradictory_revised_source`) unless explicitly superseded via `supersedes_source_claims`. Earlier `recorded_at` timestamps from the same `source_id` are refused (`source_date_regression`).
5. **Audit-Logged Rollback**: `rollback_correction` (steward-only) reverts the current head correction by appending a new restorative claim version (`restores_claim_id`, `reverts_correction_id`) and recording an immutable entry in `rollback_history`, leaving all prior versions intact. Repeating rollback is refused (`already_rolled_back`).
6. **Explicit Unproven Specs, Licensing States, No Source Bytes & Collection Boundary**: `verification_state` and `license_state` remain explicit (`unverified_evidence_cannot_verify` blocks unverified promotion); publishing requires `license_state` in `{"cleared", "synthetic"}` (`unapproved_license_state` otherwise); raw source byte fields are refused (`unapproved_source_bytes`); non-`hardware_catalog` targets (`forbidden_target_collection`) and unit serial / device / tenant keys (`forbidden_unit_or_tenant_identifier`) are refused at any depth.

## Input Contract

`HardwareCatalogCorrectionEngine.apply(operation)` accepts operations with `target_collection: "hardware_catalog"`:

- `register_actor`: `{actor: {actor_id, role, display_name?, synthetic?}}` where `role` is one of `catalog_viewer`, `catalog_contributor`, `catalog_reviewer`, `catalog_steward`
- `register_claim`: `{claim: {claim_id, subject_id, subject_kind, scope, attribute, value, unit?, condition?, verification_state?, license_state?, published?, provenance: {source_id, source_record_id, recorded_at, source_revision?}}}`
- `register_source_claim`: `{source_claim: {source_claim_id, subject_id, scope, attribute, value, unit?, condition?, verification_state?, license_state?, provenance}}`
- `publish_claim`: `{claim_id, actor_id, published_at}`
- `propose_correction`: `{correction_id?, target_claim_id, subject_id, scope, attribute, expected_version, proposed_value, proposed_unit?, proposed_condition?, proposed_verification_state?, proposed_license_state?, publish?, reason_code, reason, submitted_by, submitted_at, evidence: {source_id, source_record_id, recorded_at, source_revision?, verification_state?, license_state?, revised_sources?, supersedes_source_claims?, note?}}`
- `review_correction`: `{correction_id, reviewed_by, reviewed_at, decision: "approve" | "reject", review_note?}`
- `apply_correction`: `{correction_id, applied_by, applied_at}`
- `rollback_correction`: `{correction_id, rolled_back_by, rolled_back_at, reason, expected_version?}`
- `trace_correction`: `{correction_id}`
- `trace_claim`: `{claim_id}` | `{subject_id, scope, attribute}`

Refusals: `invalid_operation_shape`, `forbidden_target_collection`, `unapproved_source_bytes`, `forbidden_unit_or_tenant_identifier`, `unknown_operation`, `invalid_actor_shape`, `unknown_authority_role`, `actor_id_conflict`, `invalid_authority_actor`, `unknown_actor`, `insufficient_authority`, `invalid_claim_shape`, `invalid_verification_state`, `invalid_license_state`, `unapproved_license_state`, `claim_id_conflict`, `slot_already_initialized`, `invalid_source_claim_shape`, `source_claim_id_conflict`, `invalid_publish_shape`, `unknown_claim`, `inactive_claim`, `invalid_correction_shape`, `scope_mismatch`, `stale_correction_version`, `missing_evidence`, `invalid_evidence_shape`, `source_date_regression`, `unverified_evidence_cannot_verify`, `contradictory_revised_source`, `duplicate_correction_id`, `invalid_review_shape`, `unknown_correction`, `invalid_correction_state`, `self_review_forbidden`, `invalid_apply_shape`, `peer_review_required`, `already_applied`, `invalid_rollback_shape`, `already_rolled_back`, `invalid_lookup_shape`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok" | "duplicate", ...}` — returning `actor`, `claim`, `source_claim`, `correction_id`, `status`, `expected_version`, `version`, `before_claim_id`, `after_claim_id`, `before_record`, `after_record`, `reason_code`, `source_id`, `rollback_id`, `reverted_claim_id`, `restored_from_claim_id`, `restored_claim_id`, or trace structures (`active_claim`, `current_version`, `lineage_chain`, `immutable_snapshots`, `corrections`, `rollbacks`).
- **Refused**: `{disposition: "refused", reason: "<refusal_code>", [expected_version | current_version | active_claim_id | conflicting_sources | forbidden_fields | expected_scope | provided_scope | status]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `CC-001` | Peer-reviewed errata correction on `memory_gb` (`12 -> 16`) | `pending_review` -> `approved` -> `applied` (`version: 2`, `lineage_length: 2`) | Before/after records traceable, source/reason linked, immutable lineage preserved |
| `CC-002` | Viewer propose, contributor self-approve, unreviewed apply, reviewer self-review, reviewer rollback | `insufficient_authority`, `peer_review_required`, `self_review_forbidden` | Synthetic authority roles & two-person peer review enforced |
| `CC-003` | Concurrent proposals on `v1`; `corr-conc-1` applies to `v2`; stale propose & stale review | `accepted` (`v2`), then `refused`/`stale_correction_version` | Stale correction version & concurrent review fail safely |
| `CC-004` | Two proposals both approved at `v1`; first applies, second races at `apply_correction` | `corr-race-1` -> `v2`; `corr-race-2` -> `refused`/`stale_correction_version` | Concurrent approved edits fail safely on optimistic lock |
| `CC-005` | Steward rolls back `corr-rb-1`, repeats rollback, traces claim | `accepted` (`v3` restoring `v1`), then `refused`/`already_rolled_back` | Restorative rollback preserves `v1`/`v2`/`v3` lineage and audit log |
| `CC-006` | Sequential `v1 -> v2 -> v3`, attempt to roll back non-head `corr-head-1` | `refused`/`stale_correction_version` (`current_version: 3`) | Non-head rollback refused to keep lineage linear |
| `CC-007` | Correction with disagreeing `revised_sources` (`250 W` vs `275 W`) | `refused`/`contradictory_revised_source` | Contradictory revised sources never silently averaged or applied |
| `CC-008` | Correction contradicting active verified `sc-synth-vendor-b`, then explicitly superseding it | `refused`/`contradictory_revised_source`, then `accepted` (`v2`) | Independent verified source contradiction requires explicit supersession |
| `CC-009` | Cross-scope edit (`stepping` on `board` claim), then scoped `board` correction | `refused`/`scope_mismatch`, then `accepted`; `stepping` stays `v1` | Scoped corrections never mutate unrelated scopes |
| `CC-010` | Earlier `recorded_at` from same source; rejected review; apply rejected correction | `source_date_regression`, `rejected`, `invalid_correction_state` | Source-date regression guard & rejection lifecycle |
| `CC-011` | Publish unverified license, verify from unverified evidence, clear license then publish | `unapproved_license_state`, `unverified_evidence_cannot_verify`, then `accepted` | Unproven specs & licensing states remain explicit |
| `CC-012` | `raw_source_bytes` & nested `source_bytes` in payloads | `refused`/`unapproved_source_bytes` | Unapproved source bytes never published |
| `CC-013` | `user_data` target, `unit_serial`, `tenant_id`, SMBIOS placeholder | `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `invalid_claim_shape` | Collection & privacy boundary enforced |
| `CC-014` | Missing evidence, unknown claim/correction, unknown operation | `missing_evidence`, `unknown_claim`, `unknown_correction`, `unknown_operation` | Deterministic input validation |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Before/after records remain traceable and correction reason/source linked; concurrent edits fail safely | `CC-001`, `CC-003`, `CC-004`; `test_peer_reviewed_correction_preserves_immutable_lineage`, `test_concurrent_edits_fail_safely` | `PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q packages/uad_hardware_catalog_corrections/` |
| The spec names the exact input contract, expected output shape and evidence or disposition for the cases in `catalog-corrections.json` | Input contract, output shape, and 14-row fixture table above | Reviewer diff against `catalog-corrections.json` |
| The implementation passes the named fixture cases | `tests/fixtures/uad/hardware-catalog/catalog-corrections.json` (14 cases) | `test_fixture_cases_replay` |
| Testing requirements: synthetic authority roles, stale correction version, rollback, contradictory revised source | `CC-002`..`CC-008`; dedicated unit tests | `test_e08_wp25_catalog_corrections.py` |
