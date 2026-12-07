# Hardware Specifications (`UAD-E08-WP20-T01`)

- **Issue**: `#598` (`UAD-E08-WP20-T01`), Parent `#576` (`UAD-E08-WP20`), Subtask `#620` (`UAD-E08-WP20-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/hardware-specifications/schema.v1.json`](../../../schemas/hardware-catalog/hardware-specifications/schema.v1.json)
- **Implementation**: [`schemas/hardware-catalog/hardware-specifications/e08_wp20_hardware_specifications.py`](../../../schemas/hardware-catalog/hardware-specifications/e08_wp20_hardware_specifications.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/hardware-specifications.json`](../../../tests/fixtures/uad/hardware-catalog/hardware-specifications.json)
- **Tests**: [`schemas/hardware-catalog/hardware-specifications/test_e08_wp20_hardware_specifications.py`](../../../schemas/hardware-catalog/hardware-specifications/test_e08_wp20_hardware_specifications.py)
- **Dependencies**: Product model catalog (`#529` / `UAD-E08-WP04-T01`) and [`docs/architecture/three-collections.md`](../../architecture/three-collections.md).

## Core Invariants

1. **Typed Specification Claims**: Every claim carries `claim_id`, `spec_name`, `spec_type` (`power`, `energy`, `frequency`, `capacity`, `count`, `boolean`, `string`), `raw_value`, `raw_unit`, `normalized_value`, `normalized_unit`, `unit_standard`, structured `condition` (`condition_key`), `source_id`, `source_revision`, `status` (`verified` | `unverified` | `unknown`), `license_state`, and `recorded_at`.
2. **Unit Normalization Preserves Raw Values**: Exact `decimal.Decimal` scaling normalizes `power` (`mW`, `W`, `kW` -> `"W"`), `energy` (`mWh`, `Wh`, `kWh` -> `"Wh"`), `frequency` (`Hz`, `kHz`, `MHz`, `GHz` -> `"Hz"`), and `capacity` (SI decimal `B`..`PB` and IEC binary `B`, `KiB`..`PiB` -> `"byte"`) without scientific notation or float rounding, while preserving `raw_value` and `raw_unit` verbatim.
3. **Incompatible Dimensions & Capacity Standards Fail Closed**: Watts (`power`) and watt-hours (`energy`) are incompatible physical dimensions (`incompatible_unit_dimension`). Mixing binary units (`KiB`..`PiB`) with `unit_standard: "si_decimal"` or decimal units (`KB`..`PB`) with `unit_standard: "iec_binary"` is refused (`ambiguous_unit_standard`). Comparing `1 TB` (`1000000000000 byte`) against `1 TiB` (`1099511627776 byte`) under the same condition flags a contradiction rather than conflating or averaging.
4. **Comparable Conditions Only**: Claims are grouped by `(spec_name, spec_type, condition_key)`. Distinct conditions (e.g., `{"clock_mode": "base"}` vs `{"clock_mode": "boost"}`) resolve independently and never conflict or average. Explicit `compare_spec_claims` across distinct conditions is refused (`non_comparable_conditions`).
5. **Contradictions Flagged, Not Averaged**: Multiple non-null claims under the same `(spec_name, spec_type, condition_key)` with differing normalized values set `consensus_status: "contradictory"`, `contradiction_flagged: true`, `resolved_value: null`, and retain every raw entry in `conflicting_values`. Clean `"curated"` publication is blocked (`contradictory_spec_conflict`). Re-submitting the same `(source_id, claim_id)` updates that source's claim in place.
6. **Unknown Claims & Zero Family-Average Gap Filling**: Claims with `status: "unknown"` require `value: null` (`unknown_claim_must_have_null_value`) and resolve to `consensus_status: "unknown"`, `resolved_value: null`, `family_average_used: false`. Numeric gaps are never filled from sibling products in `product_family_id`, and explicit backfill flags (`fill_from_family_average: true`, `claim_origin: "family_average"`) are refused (`family_average_fill_forbidden`).
7. **Collection Boundary, Licensing & Zero Source Bytes**: `hardware_catalog` only (`forbidden_target_collection`). Unit serials, `device_id` / `device_uuid`, `tenant_id`, `user_id`, `observation_id`, `installation_id`, and raw observations are rejected at any depth (`forbidden_unit_or_tenant_identifier`). Unproven specs and unapproved licenses (`unapproved_proprietary`, `unknown_license`) stay explicit on unpublished drafts (`published: false`) and cannot be published (`unapproved_license_state`); `restricted_scrape`, `raw_source_bytes`, and `publish_source_bytes: true` are refused (`unapproved_source_bytes_refused`).

## Input Contract

`HardwareSpecificationStore.apply(operation)` accepts JSON-compatible objects with `target_collection: "hardware_catalog"` (optional on read-only `resolve_specifications` and `compare_spec_claims`):

| Operation | Required Input Fields | Optional Input Fields |
| --- | --- | --- |
| `register_subject` | `subject_type` (`"product"` \| `"revision"`), `subject_id`, `manufacturer_id`, `model_slug`, `registered_at`, `license_state`, `evidence[]` (`{issuer_id, kind, source, rights, license_state, terms, retrieved_at}`) | `product_family_id`, `revision_id` (required when `subject_type == "revision"`), `spec_claims[]` |
| `record_spec_claim` | `subject_id`, `claim` (`{claim_id, spec_name, spec_type, value, condition, source_id, source_revision, status, recorded_at}`) | `claim.unit`, `claim.unit_standard`, `claim.license_state`, `evidence[]` |
| `resolve_specifications` | `subject_id` | `spec_name`, `condition` |
| `compare_spec_claims` | `subject_id`, `claim_id_a`, `claim_id_b` | — |
| `publish_subject` | `subject_id`, `curated_by`, `curation_status` (`"curated"` \| `"disputed"`), `curated_at` | — |

Refusal reason codes: `invalid_operation`, `unknown_operation`, `forbidden_target_collection`, `unapproved_source_bytes_refused`, `forbidden_unit_or_tenant_identifier`, `family_average_fill_forbidden`, `invalid_subject_shape`, `duplicate_subject`, `unknown_subject`, `missing_evidence`, `invalid_evidence_shape`, `cleared_rights_require_terms`, `unapproved_license_state`, `invalid_spec_claim`, `duplicate_claim`, `invalid_condition`, `invalid_unit`, `incompatible_unit_dimension`, `ambiguous_unit_standard`, `unknown_claim_must_have_null_value`, `non_unknown_claim_requires_value`, `invalid_spec_value`, `unknown_claim`, `non_comparable_spec_name`, `non_comparable_conditions`, `curation_required`, `contradictory_spec_conflict`.

## Expected Output Shape

- **Accepted (`register_subject`, `publish_subject`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "record": <object conforming to schema.v1.json>}`.
- **Accepted (`record_spec_claim`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "claim": <normalized spec_claim>, "record": <object conforming to schema.v1.json>}`.
- **Accepted (`resolve_specifications`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "resolution": {"subject_id", "product_family_id", "family_average_used": false, "resolutions", "has_contradictory_specs"}, "record": <object conforming to schema.v1.json>}`.
- **Accepted (`compare_spec_claims`)**: `{"disposition": "accepted", "reason": "ok", "collection": "hardware_catalog", "comparison": {"subject_id", "spec_name", "spec_type", "condition_key", "comparable": true, "outcome": "equivalent"|"contradictory"|"unknown", "averaged": false, "claim_a", "claim_b"}}`.
- **Refused**: `{"disposition": "refused", "reason": "<refusal_code>", ["forbidden_fields": ["..."]]}`.

## Fixture Case Evidence and Dispositions (`tests/fixtures/uad/hardware-catalog/hardware-specifications.json`)

| Case ID | Input Summary | Expected Disposition & Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `HS-001-REGISTER-PRODUCT-WITH-POWER-AND-ENERGY` | Register `synth-laptop-x1` with `1500 mW` and `72000 mWh` | `accepted` / `ok` | Raw values preserved (`1500 mW` -> `"1.5" W`, `72000 mWh` -> `"72" Wh`). |
| `HS-002-WATTS-VS-WATT-HOURS-POWER-REFUSED` | Submit `unit: "Wh"` for `spec_type: "power"` | `refused` / `incompatible_unit_dimension` | Watts and watt-hours cannot be conflated on power claims. |
| `HS-003-WATT-HOURS-VS-WATTS-ENERGY-REFUSED` | Submit `unit: "W"` for `spec_type: "energy"` | `refused` / `incompatible_unit_dimension` | Watts and watt-hours cannot be conflated on energy claims. |
| `HS-004-RECORD-SUSTAINED-TDP-WATTS` | Record `65 W` sustained TDP on `synth-laptop-x1` | `accepted` / `ok` | Valid power claim normalized to `"65" W`. |
| `HS-005-COMPARE-WATTS-VS-WATT-HOURS-REFUSED` | `compare_spec_claims` between `65 W` and `72000 mWh` | `refused` / `incompatible_unit_dimension` | Power vs energy comparison refused. |
| `HS-006-BASE-CLOCK-GHZ-NORMALIZATION` | Register `synth-cpu-z9` with `"3.8" GHz` base clock | `accepted` / `ok` | Raw `"3.8" GHz` preserved, normalized `"3800000000" Hz`. |
| `HS-007-BASE-CLOCK-MHZ-AGREES-PRESERVES-RAW` | Add `3800 MHz` base clock from second source | `accepted` / `ok` | Both raw values kept; agrees at `"3800000000" Hz`. |
| `HS-008-BOOST-CLOCK-SEPARATE-CONDITION-NO-CONFLICT` | Add `5.1 GHz` under `{"clock_mode": "boost"}` | `accepted` / `ok` | Base vs boost kept independent; no conflict or averaging. |
| `HS-009-COMPARE-BASE-VS-BOOST-NON-COMPARABLE-REFUSED` | `compare_spec_claims` between `base` and `boost` claims | `refused` / `non_comparable_conditions` | Comparable conditions only. |
| `HS-010-CONTRADICTORY-BOOST-CLOCK-FLAGGED-NOT-AVERAGED` | Second source claims `5200 MHz` boost clock | `accepted` / `ok` | Boost flagged `contradictory` (`resolved_value: null`, not averaged). |
| `HS-011-SOURCE-CORRECTION-RESOLVES-CONTRADICTION` | Re-submit `(src-synth-bench, claim-boost-mhz-conflict)` at `5.1 GHz` | `accepted` / `ok` | In-place source revision correction resolves conflict. |
| `HS-012-DECIMAL-CAPACITY-1TB-VS-1000GB-AGREE` | `"1" TB` and `"1000" GB` under `raw_advertised` | `accepted` / `ok` | SI decimal agreement (`"1000000000000" byte`), raw values kept. |
| `HS-013-BINARY-CAPACITY-1GIB-VS-1024MIB-AGREE` | `"1" GiB` and `"1024" MiB` under `usable_iec` | `accepted` / `ok` | IEC binary agreement (`"1073741824" byte`), raw values kept. |
| `HS-014-DECIMAL-TB-VS-BINARY-TIB-NOT-CONFLATED` | `"1" TB` vs `"1" TiB` under same `raw_advertised` | `accepted` / `ok` | Flagged `contradictory` (`1000000000000` vs `1099511627776`), not averaged. |
| `HS-015-AMBIGUOUS-CAPACITY-STANDARD-REFUSED` | `"1000" GiB` with `unit_standard: "si_decimal"` | `refused` / `ambiguous_unit_standard` | SI/IEC unit-standard mismatch refused. |
| `HS-016-UNKNOWN-CLAIM-EXPLICIT-NO-FAMILY-AVERAGE` | Sibling `synth-cpu-z9-lite` in `fam-synth-z` with `status: "unknown"` | `accepted` / `ok` | `resolved_value: null`, `family_average_used: false`; no gap fill from `synth-cpu-z9`. |
| `HS-017-UNKNOWN-CLAIM-WITH-NUMERIC-VALUE-REFUSED` | `status: "unknown"` paired with `value: 65` | `refused` / `unknown_claim_must_have_null_value` | Unknown claims cannot carry fabricated numeric values. |
| `HS-018-FAMILY-AVERAGE-FILL-ATTEMPT-REFUSED` | `resolve_specifications` with `fill_from_family_average: true` | `refused` / `family_average_fill_forbidden` | Family-average gap filling explicitly blocked. |
| `HS-019-UNPROVEN-SPEC-AND-UNAPPROVED-LICENSE-DRAFT` | Revision `B0` with `unapproved_proprietary` and `unverified` 125 W | `accepted` / `ok` | Explicit `published: false`, `rights_cleared: false`, `unverified` preserved. |
| `HS-020-PUBLISH-UNAPPROVED-LICENSE-REFUSED` | `publish_subject` on `synth-cpu-z9-b0` | `refused` / `unapproved_license_state` | Unapproved license blocked from publication. |
| `HS-021-PUBLISH-CONTRADICTORY-CURATED-REFUSED` | `publish_subject` (`curated`) on `synth-ssd-mixed` | `refused` / `contradictory_spec_conflict` | Unresolved contradiction blocks clean curated publication. |
| `HS-022-PUBLISH-CLEARED-SUBJECT-ACCEPTED` | `publish_subject` on `synth-cpu-z9` with curation | `accepted` / `ok` | Sets `published: true` with `source_bytes_published: false`. |
| `HS-023-RAW-SOURCE-BYTES-REFUSED` | Payload with `raw_source_bytes` and `publish_source_bytes: true` | `refused` / `unapproved_source_bytes_refused` | Unapproved source bytes never admitted or published. |
| `HS-024-FORBIDDEN-UNIT-SERIAL-TENANT-REFUSED` | Payload with `unit_serial`, `tenant_id`, `device_uuid`, `observation_id` | `refused` / `forbidden_unit_or_tenant_identifier` | Unit serials, tenant/device IDs, and observations rejected at any depth. |
| `HS-025-FORBIDDEN-TARGET-COLLECTION-REFUSED` | Operation targeting `user_data` | `refused` / `forbidden_target_collection` | `hardware_catalog` collection boundary enforced. |

## Traceability to Acceptance Criteria & Testing Requirements

| Criterion / Testing Requirement | Artifact Evidence | Verification |
| --- | --- | --- |
| Unit normalization preserves raw values; comparable conditions only; contradictions are flagged not averaged | `HS-001`..`HS-014`; `test_unit_normalization_preserves_raw_values`, `test_comparable_conditions_and_contradiction_flagging` | `PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/hardware-specifications/` |
| Spec names exact input contract, expected output shape, and evidence/disposition for `hardware-specifications.json` | Input Contract, Expected Output Shape, and 25-row evidence table above | `test_spec_doc_covers_all_fixture_cases` |
| Implementation or versioned contract passes named fixture cases | `tests/fixtures/uad/hardware-catalog/hardware-specifications.json` (25 cases) | `test_e08_wp20_hardware_specifications_fixture_cases` |
| Watts vs watt-hours, base vs boost clocks, decimal vs binary capacity, and unknown claim (no family-average fill) | `HS-002`..`HS-005` (W vs Wh), `HS-006`..`HS-011` (base vs boost), `HS-012`..`HS-015` (decimal vs binary), `HS-016`..`HS-018` (unknown claim & no family average) | `test_e08_wp20_hardware_specifications.py` |
