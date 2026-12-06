# Product Model Catalog Specification (`UAD-E08-WP04-T01`)

- **Issue**: `#529` (`UAD-E08-WP04-T01`), Parent `#507` (`UAD-E08-WP04`), Subtask `#561` (`UAD-E08-WP04-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/product-model-catalog/model-catalog.v1.json`](../../../schemas/hardware-catalog/product-model-catalog/model-catalog.v1.json)
- **Resolver Implementation**: [`schemas/hardware-catalog/product-model-catalog/product_model_catalog.py`](../../../schemas/hardware-catalog/product-model-catalog/product_model_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/product-model-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/product-model-catalog.json)
- **Dependency**: product family catalog (#528) — model records reference the family id from that contract.

## Core Invariants

1. **Functional Identity Under Manufacturer And Family**: a model id is uuid5 over manufacturer id, family id and model slug. Two ambiguous model names under different families or manufacturers stay separate — identity is never merged from plain text.
2. **Regional Naming Never Splits Identity**: regional names are region-scoped labels with a source and time; they attach to the existing model id and never create a new product.
3. **OEM Relabels Are Evidence-Backed Aliases**: `oem` (and `regional` / `marketing` / `historical`) aliases carry a source and timestamp; they never change the model id.
4. **Curated Publication**: a published canonical record must carry a curated source and an explicit status (`curated` or `disputed`). Publishing without curation is refused with `curation_required`; unpublished records stay `published: false` with unverified specs.
5. **Evidence-Backed Part References**: every part reference records the part number with its source and an ISO-8601 UTC `recorded_at`.
6. **Collection Boundary (`hardware_catalog` only)**: tenant, serial, unit, device, installation, raw observation and source-byte keys are refused at any depth with `forbidden_unit_or_tenant_identifier`; source bytes are never published.

## Input Contract

`ProductModelCatalogStore.apply(operation)` accepts operations with `target_collection: "hardware_catalog"`:

- `register_model`: `{manufacturer_id, family_id, model_slug, effective_name, registered_at, spec_claims?, evidence[]}`
- `publish_model`: `{model_id, curated_by, curation_status, curated_at}`
- `record_part_reference`: `{model_id, part_number, source_id, recorded_at}`
- `record_regional_name`: `{model_id, name, region, source_id, recorded_at}`
- `record_alias`: `{model_id, alias, alias_type, source_id, recorded_at}`

Refusals: `invalid_model_shape`, `duplicate_model`, `missing_evidence`, `invalid_evidence_shape`, `unknown_model`, `curation_required`, `invalid_part_reference`, `invalid_regional_name`, `invalid_alias_shape`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", record: <conforms to model-catalog.v1.json>}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `PM-001` | valid model, unverified spec | `accepted` / `ok` | Unpublished, explicit unverified specs. |
| `PM-002` | same label under another family | `accepted` / `ok` | Distinct model id — ambiguous names stay separate. |
| `PM-003` | same label under another manufacturer | `accepted` / `ok` | Distinct model id across brands. |
| `PM-004` | publish without curation | `refused` / `curation_required` | Curated source and status mandatory. |
| `PM-005` | publish with curation | `accepted` / `ok` | Published record carries curator, status, time. |
| `PM-006` | part reference with source | `accepted` / `ok` | Evidence-backed part references. |
| `PM-007` | regional name | `accepted` / `ok` | Same model id; regional naming never splits. |
| `PM-008` | OEM relabel alias | `accepted` / `ok` | Same model id; alias never creates identity. |
| `PM-009` | tenant/serial/device keys | `refused` / `forbidden_unit_or_tenant_identifier` | Zero unit data in hardware_catalog. |
| `PM-010` | unit key nested in evidence | `refused` / `forbidden_unit_or_tenant_identifier` | Refused at any depth. |
| `PM-011` | raw source bytes | `refused` / `forbidden_unit_or_tenant_identifier` | No unapproved source bytes. |
| `PM-012` | user_data target | `refused` / `forbidden_target_collection` | Collection boundary. |
| `PM-013` | no evidence | `refused` / `missing_evidence` | Evidence mandatory. |
| `PM-014` | duplicate scope | `refused` / `duplicate_model` | One identity per manufacturer+family+slug. |
| `PM-015` | publish unknown model | `refused` / `unknown_model` | Unknown ids refused. |
| `PM-016` | alias type outside vocabulary | `refused` / `invalid_alias_shape` | Closed alias vocabulary. |
| `PM-017` | part reference unknown model | `refused` / `unknown_model` | Unknown ids refused. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Two ambiguous model names remain separate; every published canonical record has a curated source and status | `PM-001`..`PM-005`, `PM-014`; `test_same_plain_label_across_families_stays_separate`, `test_published_records_carry_curated_source_and_status` | `pytest -q schemas/hardware-catalog/product-model-catalog/` |
| The spec names the exact input contract, expected output shape and evidence/disposition per case | Input contract and output shape sections above; 17-row evidence table | Reviewer diff against the fixture |
| The implementation passes the named fixture cases | `tests/fixtures/uad/hardware-catalog/product-model-catalog.json` (17 cases) | `test_fixture_cases_replay` |
| Testing requirement: same plain label across families, OEM relabel, and evidence-backed alias | `PM-002`, `PM-008`, `PM-006`; `test_oem_relabel_and_regional_name_never_create_identity` | `test_fixture_cases_replay` |
