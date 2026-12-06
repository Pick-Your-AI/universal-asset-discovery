# SKU Catalog Specification (`UAD-E08-WP05-T01`)

- **Issue**: `#530` (`UAD-E08-WP05-T01`), Parent `#508` (`UAD-E08-WP05`), Subtask `#562` (`UAD-E08-WP05-T01-ST01`)
- **Role**: `HARDWARE_CATALOG_ENGINEER`
- **Schema Contract**: [`schemas/hardware-catalog/sku-catalog/sku-catalog.v1.json`](../../../schemas/hardware-catalog/sku-catalog/sku-catalog.v1.json)
- **Resolver Implementation**: [`schemas/hardware-catalog/sku-catalog/e08_sku_catalog.py`](../../../schemas/hardware-catalog/sku-catalog/e08_sku_catalog.py)
- **Fixture**: [`tests/fixtures/uad/hardware-catalog/sku-catalog.json`](../../../tests/fixtures/uad/hardware-catalog/sku-catalog.json)
- **Dependency**: product model catalog (`#529`) — SKU records reference the functional `model_id` from that contract.

## Core Invariants

1. **Multiple SKUs Per Model Without Collapsing Variants**: each SKU identity is deterministic (`uuid5` over `model_id`, `normalized_sku_code`, `market`, `capacity`, `oem_channel`, and `bundle_qualifier`). Multiple SKUs can map to the same `model_id`, and distinct market/regional, capacity, OEM channel, or bundle variants stay separate and are never collapsed.
2. **Safe Whitespace Normalization Without Suffix Stripping**: `normalize_sku_code` NFC-normalizes, trims leading/trailing whitespace, collapses consecutive internal whitespace to single spaces, and uppercases. Hyphens, punctuation, regional suffixes (e.g., `-US`, `-EU`, `-JP`), and token boundaries are preserved strictly. Replaying a known SKU with benign leading/trailing or repeated whitespace returns `exact` (`whitespace_normalized: true`); token-splitting internal whitespace, undocumented regional suffixes, and random unit identifiers resolve to `unknown`.
3. **No Serial or Listing-ID Misuse**: `register_sku` refuses serial-like or listing-ID-like SKU values (`SN-...`, `SERIAL-...`, `LISTING-...`, `AUCTION-...`, `OFFER-...`) with `serial_or_listing_id_misuse`. `resolve_sku` never matches unit serials or listing IDs and returns `outcome: "unknown"`.
4. **Explicit Unproven Specs, Licensing States, and Curated Publication**: unproven specs carry `verification_state` (`verified`, `unverified`, `unknown`; default `unverified`), licensing states remain explicit via `license_state` (`unverified`, `verified`, `cleared`, `proprietary`, `open`, `unknown`; default `unverified`), and publishing requires `curated_by`, `curation_status`, and `curated_at` while refusing evidence with `rights: "not_cleared"` (`unapproved_source_rights`).
5. **Collection Boundary (`hardware_catalog` only)**: serial, listing-ID, unit, device, installation, tenant, raw observation, and source-byte keys (`raw_source_bytes`, `publish_source_bytes`, `source_bytes`) are refused at any depth with `forbidden_unit_or_tenant_identifier`; non-`hardware_catalog` targets fail with `forbidden_target_collection`.

## Input Contract

`SkuCatalogStore.apply(operation)` accepts operations with `target_collection: "hardware_catalog"`:

- `register_sku`: `{model_id, sku_code, registered_at, evidence[], manufacturer_id?, market?, capacity?, oem_channel?, bundle_qualifier?, license_state?, spec_claims?}`
- `publish_sku`: `{sku_id, curated_by, curation_status, curated_at}`
- `resolve_sku`: `{sku_code, model_id?, market?, capacity?, oem_channel?, bundle_qualifier?}`
- `list_model_skus`: `{model_id}`

Refusals: `invalid_operation_shape`, `invalid_sku_shape`, `serial_or_listing_id_misuse`, `missing_evidence`, `invalid_evidence_shape`, `duplicate_sku`, `unknown_sku`, `curation_required`, `unapproved_source_rights`, `invalid_lookup_shape`, `forbidden_target_collection`, `forbidden_unit_or_tenant_identifier`, `unknown_operation`.

## Expected Output Shape

- **Accepted (`register_sku` / `publish_sku`)**: `{disposition: "accepted", reason: "ok", record: <conforms to sku-catalog.v1.json>}`.
- **Accepted (`resolve_sku`)**: `{disposition: "accepted", reason: "ok", match: {outcome: "exact" | "ambiguous" | "unknown", reason, raw_sku_code, normalized_sku_code, whitespace_normalized, sku_id, model_id, candidates, [record]}}`.
- **Accepted (`list_model_skus`)**: `{disposition: "accepted", reason: "ok", model_id, sku_ids, records}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>, [forbidden_fields]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Expected Disposition & Outcome/Reason | Key Invariant Verified |
| --- | --- | --- | --- |
| `SKU-001` | valid US 16GB retail standalone SKU | `accepted` / `ok` | Unpublished, explicit `unverified` specs and `license_state`. |
| `SKU-002` | same model, EU regional variant | `accepted` / `ok` | Distinct `sku_id` on same `model_id`; regional variants not collapsed. |
| `SKU-003` | same model, 8GB capacity variant | `accepted` / `ok` | Distinct `sku_id` on same `model_id`; capacity variants not collapsed. |
| `SKU-004` | same model, OEM channel & bundle variant | `accepted` / `ok` | Distinct `sku_id` with `oem_channel` and `bundle_qualifier`. |
| `SKU-005` | list all SKUs for shared model | `accepted` / `ok` | Returns all 4 variants (`sku_count: 4`). |
| `SKU-006` | replay known SKU | `accepted` / `match.outcome = "exact"` | Exact match (`whitespace_normalized: false`). |
| `SKU-007` | replay SKU with leading/trailing whitespace | `accepted` / `match.outcome = "exact"` | Exact match (`whitespace_normalized: true`). |
| `SKU-008` | replay SKU with token-splitting space | `accepted` / `match.outcome = "unknown"` | Token-splitting space does not fuzzy-match. |
| `SKU-009` | replay SKU with undocumented `-JP` suffix | `accepted` / `match.outcome = "unknown"` | Regional suffix never stripped or collapsed. |
| `SKU-010` | replay random unit identifier | `accepted` / `match.outcome = "unknown"` | Random unit identifier never matches a SKU. |
| `SKU-011` | replay serial-prefixed identifier | `accepted` / `match.outcome = "unknown"` | Serial identifier rejected as non-SKU (`serial_or_listing_id_not_a_sku`). |
| `SKU-012` | publish without curation | `refused` / `curation_required` | Curated source and status mandatory. |
| `SKU-013` | publish with curation | `accepted` / `ok` | Published record carries curator, status, and timestamp. |
| `SKU-014` | register SKU with `rights: "not_cleared"` | `accepted` / `ok` | Stored unpublished with explicit `license_state`. |
| `SKU-015` | publish SKU with `not_cleared` evidence | `refused` / `unapproved_source_rights` | Unapproved source rights blocked from publication. |
| `SKU-016` | register listing ID as `sku_code` | `refused` / `serial_or_listing_id_misuse` | Marketplace listing-ID misuse refused. |
| `SKU-017` | `serial_number`, `listing_id`, `tenant_id`, `device_id` keys | `refused` / `forbidden_unit_or_tenant_identifier` | Zero unit, listing, or tenant data in `hardware_catalog`. |
| `SKU-018` | nested `raw_source_bytes` in evidence | `refused` / `forbidden_unit_or_tenant_identifier` | Unapproved source bytes refused at any depth. |
| `SKU-019` | `user_data` target collection | `refused` / `forbidden_target_collection` | Collection boundary enforced. |
| `SKU-020` | empty evidence list | `refused` / `missing_evidence` | Evidence mandatory. |
| `SKU-021` | duplicate model + SKU + qualifiers | `refused` / `duplicate_sku` | Duplicate variant registration refused. |
| `SKU-022` | publish unknown `sku_id` | `refused` / `unknown_sku` | Unknown `sku_id` refused. |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Multiple SKUs can map to the same model; distinct regional/capacity variants are not collapsed | `SKU-001`..`SKU-005`; `test_multiple_skus_same_model_distinct_variants_not_collapsed` | `pytest -p no:cacheprovider -q schemas/hardware-catalog/sku-catalog/` |
| The spec names the exact input contract, expected output shape and evidence or disposition for the cases in `sku-catalog.json` | Input contract, expected output shape, and 22-row evidence table above | Reviewer diff against `tests/fixtures/uad/hardware-catalog/sku-catalog.json` |
| The implementation or versioned contract passes the named fixture cases | `tests/fixtures/uad/hardware-catalog/sku-catalog.json` (22 cases) | `test_fixture_cases_replay` |
| Testing requirement: replay SKU known, whitespace change, regional suffix and random unit identifier; check exact/unknown outcomes | `SKU-006`..`SKU-011`; `test_replay_known_whitespace_regional_suffix_and_random_unit` | `test_fixture_cases_replay`, `test_replay_known_whitespace_regional_suffix_and_random_unit` |
