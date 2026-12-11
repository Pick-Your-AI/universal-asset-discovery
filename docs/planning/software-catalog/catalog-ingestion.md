# Catalog Ingestion Specification (`UAD-E10-WP22-T01`)

- **Issue**: `#731` (`UAD-E10-WP22-T01`), Parent `#710` (`UAD-E10-WP22`), Subtask `#752` (`UAD-E10-WP22-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Contract Directory**: [`schemas/software-catalog/catalog-ingestion/`](../../../schemas/software-catalog/catalog-ingestion/README.md) — zero `__init__.py` (flat unique basenames)
- **Synthetic Fixture**: [`tests/fixtures/uad/software-catalog/catalog-ingestion.json`](../../../tests/fixtures/uad/software-catalog/catalog-ingestion.json)
- **Dependencies**: #718 (identity model), #722 (licensing metadata).

## Core Invariants

1. **Versioned snapshots**: every staged row carries publisher/package/source identifiers, a checksum, a supported mapping version, field-level provenance and an authorized redistribution policy.
2. **Only eligible rows promote**: quarantined rows (raw user records, missing consent metadata, unknown redistribution rights, schema drift, checksum mismatch, incomplete provenance, identifier collisions) never promote.
3. **Idempotence**: staging the same snapshot again returns `idempotent` and the stage count does not grow.
4. **Distinct claim origins**: `submitted`, `observed` and `inferred` rows stay distinct stages.
5. **No device installations**: tenant, device, installation, serial and user keys are refused at any depth before any row stages.

## Input Contract

`CatalogIngestionStore.apply(operation)` accepts:

- `ingest`: `{feed: {rows: [...]}}` — each row `{publisher_id, package_id, source_id, source, mapping_version, snapshot, checksum?, provenance, consent, redistribution_policy, raw?}`
- `eligible`: `{stage_id}` → `{eligible: bool, reasons: [...]}`
- `promote`: `{stage_ids: [...]}` → `{promoted: [...], refusals: [...]}`

Refusals: `malformed_manifest`, `forbidden_keys_found`, `invalid_source`, `schema_drift`, `unknown_stage_id`, `row_not_eligible`, `unknown_operation`.

Quarantine reasons: `raw_user_record`, `consent_metadata_missing`, `redistribution_rights_unknown`, `schema_drift`, `checksum_mismatch`, `provenance_incomplete`, `identifier_collision`.

## Expected Output Shape

- **Ingest**: `{disposition: "accepted", reason: "ok", stages: [...]}` with per-row `accepted`/`idempotent`/`refused` dispositions; whole-feed refusals return `{disposition: "refused", reason: <code>}`.
- **Promote**: accepted with `promoted` rows carrying checksum, mapping version, provenance and redistribution policy; per-stage `refusals` for ineligible rows.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `CI-001` | two-row fake feed replay | both eligible, both promote |
| `CI-002` | repeated identical row | second stage `idempotent`, count unchanged |
| `CI-003` | identifier collision | second snapshot quarantined |
| `CI-004` | malformed manifest | row refusal `malformed_manifest`; empty feed refused |
| `CI-005` | missing consent metadata | quarantined; promotion refused |
| `CI-006` | unknown redistribution rights | quarantined; promotion refused |
| `CI-007` | raw user record | quarantined; cannot promote |
| `CI-008` | schema drift (unsupported mapping) | row refusal `schema_drift` |
| `CI-009` | checksum mismatch | quarantined |
| `CI-010` | incomplete provenance | quarantined |
| `CI-011` | device key nested in snapshot | whole feed `forbidden_keys_found` |
| `CI-012` | three origins, one package | three distinct eligible stages |
| `CI-013` | eligible + quarantined batch | one promotes, one refuses |
| `CI-014` | promoted row shape | carries policy, provenance, checksum, mapping version |
| `CI-015` | guessed source | row refusal `invalid_source` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Repeated inputs idempotent; schema drift or unknown licensing stays quarantined; raw user records cannot promote | `CI-002`, `CI-006`, `CI-007`, `CI-008`; dedicated tests `test_repeated_inputs_idempotent`, `test_raw_records_and_unknown_rights_never_promote` | `pytest -q schemas/software-catalog/` |
| Spec names the exact input contract, expected output shape and evidence/disposition per case | Sections above; 15-row evidence table | Reviewer diff against the fixture |
| Implementation passes the named fixture cases | 15 fixture cases replayed | `test_fixture_cases_replay` |
| Testing requirement: fake feed replay, identifier collision, malformed manifest, missing consent metadata, unknown redistribution rights | `CI-001`, `CI-003`, `CI-004`, `CI-005`, `CI-006`; `test_identifier_collision_quarantines_second_snapshot` | `pytest -q schemas/software-catalog/` |
