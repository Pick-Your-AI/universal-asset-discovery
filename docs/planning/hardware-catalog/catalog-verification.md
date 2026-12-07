# Hardware Catalog Verification Specification (`UAD-E08-WP26-T01`)

- **Issue**: `#604` (`UAD-E08-WP26-T01`), Parent `#582` (`UAD-E08-WP26`), Subtask `#626` (`UAD-E08-WP26-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Importable Package**: [`packages/uad_hardware_catalog_verification/`](../../../packages/uad_hardware_catalog_verification/README.md) (`e08_wp26_catalog_verification.py`)
- **Pointer Location (work item path)**: [`packages/hardware-matching/catalog-verification/README.md`](../../../packages/hardware-matching/catalog-verification/README.md) — zero Python files there.
- **Synthetic Fixture**: [`tests/fixtures/uad/hardware-catalog/catalog-verification.json`](../../../tests/fixtures/uad/hardware-catalog/catalog-verification.json)
- **Dependencies**: Hardware specifications (`#598` / `UAD-E08-WP20-T01`), Hardware catalog ingestion (`#599` / `UAD-E08-WP21-T01`), and [`docs/architecture/three-collections.md`](../../architecture/three-collections.md).

## Core Invariants

1. **One Eligible Stable Evidence Locator Per Verified Field**: Every verified field in `verified_fields[]` selects exactly one deterministic, stable, non-volatile `evidence_locator` (`https://`, `catalog://`, or `urn:`) backed by an available, digest-verified, reviewed source with cleared or synthetic redistribution rights.
2. **Disputed Claims Remain Unresolved**: Competing non-inferred claims under the same `(level, product_id, revision_id, scope, attribute, condition_key)` with differing normalized values (e.g., `8 W` vs `10 W`, or `1 TB` vs `1 TiB` under the same condition) are never averaged or auto-selected; they remain in `unresolved_fields[]` with `evidence_locator: null` and `disputed_claims`.
3. **Reviewed Sources, Digest Changes & Availability Guards**: Every referenced source is audited in `reviewed_sources[]`. A changed SHA-256 digest (`observed_digest != expected_digest` -> `source_digest_changed`), an unavailable or missing source (`source_unavailable`), or post-build source drift refuses strict publication and keeps affected fields unresolved.
4. **Exact Unit Checks & Product/Revision Levels**: Specification claims undergo exact `decimal.Decimal` unit validation (`power` -> `W`, `energy` -> `Wh`, `frequency` -> `Hz`, SI decimal and IEC binary `capacity` -> `byte`, `count`, `boolean`, `string`) recorded in `unit_checks[]`. Claims track explicit `product` vs `revision` levels (`levels.product`, `levels.revision`); uncatalogued, unsupported, unresolved, scope-mismatched, or inferred revision assertions are recorded as `unsupported_revision_assertion` and never promoted to `verified_fields`.
5. **Explicit Redistribution Decision & Licensing States**: `redistribution_decision` records `decision` (`approved` | `synthetic_only` | `blocked`), `allowed`, explicit `license_states`, and `redistribution_statuses`. Unapproved/unknown/restricted licenses, `cleared` licenses missing `terms`, and unverified/unknown/inferred specs remain explicit and block clean publication (`unapproved_license`, `unproven_spec`).
6. **Collection Boundary, Privacy & Zero Source Bytes**: `hardware_catalog` only (`forbidden_target_collection`). Unit serials, `device_uuid`, `tenant_id`, `user_id`, `observation_id`, `installation_id`, and non-PCI `device_id` fields are refused at any depth (`forbidden_unit_or_tenant_identifier`); structural 4-hex PCI `device_id` inside a PCI identifier object is allowed. SMBIOS placeholders (`To Be Filled By O.E.M.`, `Default string`, `Not Specified`) are rejected (`smbios_placeholder`). Raw source byte fields and `publish_source_bytes: true` are refused (`unapproved_source_bytes`), and `source_bytes_published` is always `false`.

## Input Contract

`HardwareCatalogVerificationEngine.apply(operation)` accepts JSON-compatible operations targeting `target_collection: "hardware_catalog"` (optional on read-only `get_checklist` and `audit_checklist`):

| Operation | Required Input Fields | Optional Input Fields |
| --- | --- | --- |
| `register_source` | `source: {source_id, evidence_locator, pinned_ref, expected_digest, retrieved_at, reviewed_by, reviewed_at, license_state, redistribution_status}` | `observed_digest`, `availability`, `unavailable_reason`, `spdx_license`, `terms`, `ingestion_stage_id`, `snapshot_id` |
| `update_source` | `source_id`, `updated_at` | `observed_digest`, `availability`, `unavailable_reason`, `license_state`, `redistribution_status`, `terms` |
| `register_subject` | `subject: {product_id, manufacturer_id, model_slug}` | `display_name`, `revisions: [{revision_id, scope, revision_label, supported?, revision_status?}]` |
| `build_checklist` | `checklist_id`, `subject: {product_id}`, `claims: [{claim_id, level, product_id, scope, attribute, value, claim_origin, verification_state, source_id, source_record_id, evidence_locator, recorded_at}]`, `built_by`, `built_at` | `subject.revision_id`, `catalog {products}`, `sources`, `claim.revision_id`, `claim.revision_scope`, `claim.spec_type`, `claim.unit`, `claim.unit_standard`, `claim.condition`, `claim.license_state` |
| `publish_checklist` | `checklist_id`, `published_by`, `published_at` | `allow_unresolved` (boolean, default `false`) |
| `get_checklist` | `checklist_id` | `target_collection` |
| `audit_checklist` | `checklist_id` | `target_collection` |

Refusal codes: `invalid_operation_shape`, `forbidden_target_collection`, `unapproved_source_bytes`, `forbidden_unit_or_tenant_identifier`, `unknown_operation`, `invalid_source_shape`, `invalid_source_digest`, `duplicate_source_id`, `unknown_source`, `invalid_license_state`, `invalid_redistribution_status`, `invalid_subject_shape`, `duplicate_subject_id`, `unknown_subject`, `smbios_placeholder`, `invalid_checklist_shape`, `duplicate_checklist_id`, `invalid_claim_shape`, `duplicate_claim_id`, `scope_mismatch`, `invalid_publish_shape`, `unknown_checklist`, `already_published`, `invalid_lookup_shape`, `unapproved_license`, `source_digest_changed`, `source_unavailable`, `unsupported_revision_assertion`, `disputed_claims`, `unit_check_failed`, `unproven_spec`, `missing_evidence_locator`, `no_verified_fields`.

## Expected Output Shape

- **Accepted (`register_source` / `update_source`)**: `{"disposition": "accepted", "reason": "ok"|"duplicate", "collection": "hardware_catalog", "source_bytes_published": false, "source": {...}}`.
- **Accepted (`register_subject`)**: `{"disposition": "accepted", "reason": "ok"|"duplicate", "collection": "hardware_catalog", "source_bytes_published": false, "subject": {...}}`.
- **Accepted (`build_checklist` / `get_checklist`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "checklist": {"checklist_id", "contract_version", "algorithm_revision", "collection", "subject", "built_by", "built_at", "checklist_status": "verified"|"partial_unresolved"|"blocked", "reviewed_sources", "unit_checks", "redistribution_decision", "levels": {"product", "revision"}, "verified_fields", "unresolved_fields", "unsupported_assertions", "blocking_reasons", "checklist_digest", "published", "publication", "source_bytes_published": false}}`.
- **Accepted (`publish_checklist`)**: `{"disposition": "accepted", "reason": "ok"|"duplicate", "collection": "hardware_catalog", "source_bytes_published": false, "checklist": {...}, "publication": {"checklist_id", "published_by", "published_at", "allow_unresolved", "published_verified_field_count", "recorded_unresolved_field_count", "source_bytes_published": false}}`.
- **Accepted (`audit_checklist`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "source_bytes_published": false, "audit": {"checklist_id", "checklist_status", "every_verified_field_has_one_eligible_locator", "disputed_claims_unresolved", "verified_field_count", "unresolved_field_count", "unit_identifiers_present": false, "source_bytes_published": false, "checklist_digest"}}`.
- **Refused**: `{"disposition": "refused", "reason": "<refusal_code>", "source_bytes_published": false, ["forbidden_fields": [...], "blocking_reasons": [...], "unresolved_fields": [...]]}`.

## Fixture Case Evidence and Dispositions (`tests/fixtures/uad/hardware-catalog/catalog-verification.json`)

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `CV-001` | Product (`tdp`, `base` 3.8 GHz / 3800 MHz, `boost` 5.1 GHz) + revision (`B1`, 32 MiB L3) from 2 reviewed sources | `accepted` / `ok`, `checklist_status: "verified"`, 5 verified, 0 unresolved, `published: true` | Single eligible stable locator per verified field, exact unit checks, product/revision levels |
| `CV-002` | Agreed `manufacturer` + disputed `active_power` (`8 W` vs `10 W`) + disputed `capacity` (`1 TB` vs `1 TiB`) | `partial_unresolved` (1 verified, 2 unresolved), strict publish `refused`/`disputed_claims`, `allow_unresolved: true` `accepted` | Disputed claims remain unresolved and never averaged |
| `CV-003` | `update_source` mutates `observed_digest` after checklist build & before re-build | `publish_checklist` `refused`/`source_digest_changed`; post-change checklist `blocked` (0 verified, 1 unresolved) | Sample source digest changes detected pre- and post-build |
| `CV-004` | Unavailable source (`upstream_503`) + unregistered missing source | `blocked` (0 verified, 2 unresolved); publish `refused`/`source_unavailable` | Unavailable sources block verification and keep fields unresolved |
| `CV-005` | `unapproved_proprietary`/`unapproved` source + `cleared` source missing `terms` | `redistribution_decision: "blocked"`, 2 unresolved; publish `refused`/`unapproved_license` | Unapproved license & cleared-without-terms blocked from publication |
| `CV-006` | Uncatalogued revision `rev-synth-z9`, unresolved `rev-synth-b0-unresolved`, scope mismatch, inferred revision | `blocked` (0 verified, 4 unresolved); publish `refused`/`unsupported_revision_assertion` | Unsupported revision assertions flagged and never promoted |
| `CV-007` | `Wh` on `power`, `GiB` with `si_decimal`, `unknown` spec with numeric `12 W` | `blocked` (0 verified, 3 unresolved); publish `refused`/`unit_check_failed` | Incompatible unit dimensions, capacity standards & unknown-value rules enforced |
| `CV-008` | Verified `core_count` alongside `unverified`, `unknown` (`null`), and `inferred` claims | `partial_unresolved` (1 verified, 3 unresolved); strict publish `refused`/`unproven_spec` | Unproven specs & inferred origins remain explicit in `unresolved_fields` |
| `CV-009` | Volatile `?token=` locator and empty locator | `blocked` (0 verified, 2 unresolved); publish `refused`/`missing_evidence_locator` | Missing or volatile evidence locators rejected from verified fields |
| `CV-010` | Subject `"To Be Filled By O.E.M."` and claim `"Default string"` | `refused`/`smbios_placeholder` on subject; checklist `blocked`, publish `refused`/`smbios_placeholder` | SMBIOS placeholders rejected |
| `CV-011` | `raw_source_bytes` and `publish_source_bytes: true` | `refused`/`unapproved_source_bytes` (`source_bytes_published: false`) | Unapproved source bytes never admitted or published |
| `CV-012` | `user_data` target, `unit_serial`, `tenant_id`, plus valid structural 4-hex PCI `device_id` | `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, then PCI `verified` | Collection & privacy boundary enforced while allowing structural PCI IDs |
| `CV-013` | Unknown op, unknown checklist, duplicate `claim_id` | `unknown_operation`, `unknown_checklist`, `duplicate_claim_id` | Deterministic input and lifecycle validation |
| `CV-014` | Inline `catalog` and `sources` for board revision `1.0` (`cleared`/`approved`) | `verified` (`redistribution_decision: "approved"`), `published: true` | Inline deterministic checklist evaluation & publication |

## Traceability to Acceptance Criteria & Testing Requirements

| Criterion / Testing Requirement | Artifact Evidence | Verification |
| --- | --- | --- |
| Each verified field has one eligible stable evidence locator; disputed claims remain unresolved | `CV-001`, `CV-002`, `CV-009`; `test_verified_fields_have_single_stable_locator_and_disputed_stay_unresolved` | `PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q packages/uad_hardware_catalog_verification/` |
| Spec names exact input contract, expected output shape, and evidence/disposition for `catalog-verification.json` | Input Contract, Expected Output Shape, and 14-row fixture table above | `test_spec_doc_and_pointer_conventions` |
| Implementation passes named fixture cases | `tests/fixtures/uad/hardware-catalog/catalog-verification.json` (14 cases) | `test_fixture_cases_replay` |
| Testing requirements: sample source digest changes, unavailable source, unapproved license, unsupported revision assertion | `CV-003`, `CV-004`, `CV-005`, `CV-006`; dedicated unit tests | `test_e08_wp26_catalog_verification.py` |
