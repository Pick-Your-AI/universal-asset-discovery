# Hardware Catalog: Document Model and Revision Resolution (`UAD-E19-WP04-T01`)

- **Work items:** [UAD-E19-WP04-T01 (#1413)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1413) · parent [UAD-E19-WP04 (#1391)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1391) · subtask [UAD-E19-WP04-T01-ST01 (#1434)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1434)
- **Authoritative contracts & schemas:** [Three independent collections](../architecture/three-collections.md), [Hardware catalog data model](../data-model/hardware-catalog.md), [ADR 0001](../adrs/0001-separate-collections.md), [Universal hardware catalog model](../../schemas/hardware-catalog/universal-hardware-catalog-model/contract.json), [Hardware catalog matching](../../packages/uad_hardware_catalog_matching/hardware_catalog_matching.py), [Revision confidence](../../packages/uad_hardware_revision_confidence/e08_wp23_revision_confidence.py), [Ingest hardware matching](../../services/ingest/matching/hardware/matching_hardware.py)
- **Source-pinned synthetic fixture:** [`tests/fixtures/catalog/e19-wp04/hardware-model-revision-resolution.json`](../../tests/fixtures/catalog/e19-wp04/hardware-model-revision-resolution.json)
- **Contract verification suite:** [`tests/contracts/test_e19_wp04_document_model_revision_resoluti.py`](../../tests/contracts/test_e19_wp04_document_model_revision_resoluti.py)

This document defines the `hardware_catalog` document model, exact identifier normalization, family vs. model alias resolution, ambiguous match handling, unknown revision and specification semantics, and the specification review evidence template. All examples are strictly synthetic and source-pinned against repository contracts, with zero unit serials stored in `hardware_catalog`.

---

## 1. Architectural Boundaries and Invariants

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` are isolated with separate owner roles and access policies ([ADR 0001](../adrs/0001-separate-collections.md)).
2. **Zero unit serial storage in `hardware_catalog`:** Physical serial numbers (`serial_number`, `unit_serial`, `physical_serial`), device UUIDs (`device_id`, `device_uuid`), `tenant_id`, `user_id`, `enrollment_id`, `observation_id`, `hostname`, `mac_address`, `asset_tag`, `system_uuid`, `smbios_uuid`, `raw_value`, and `raw_payload` belong exclusively in `user_data`. `hardware_catalog` rejects them at schema validation, matcher admission (`forbidden_unit_or_tenant_identifier`), and PostgreSQL DDL (`hardware_catalog.reject_unit_columns()` in [hardware_catalog_tables.sql](../../database/hardware_catalog/tables/hardware_catalog_tables.sql)).
3. **Source payload lineage preserved:** Raw observation payloads, digests, timestamps (`observed_at`, `ingested_at`), collector/schema versions, and `catalog_id` / `match_confidence` links live in `user_data` conforming to [schemas/observations/v1.json](../../schemas/observations/v1.json) and [source-provenance.md](../data-model/source-provenance.md). Catalog records cite rights-cleared (`cleared` with `terms`) or `synthetic` provenance and never publish unapproved `raw_source_bytes`.
4. **Unverified and unknown fields remain explicit:** Missing revisions stay `unresolved` (`revision_label: null`) rather than adopting the first observed unit as a default. Unsupported specifications stay `unknown` (`value: null`, `family_average_used: false`) rather than interpolating from family averages.
5. **Passive discovery only:** Catalog matching and observation ingestion never start, benchmark, or control compute workloads. Compute participation requires a separate explicit opt-in that defaults to `off`.

---

## 2. Document Model (`hardware_catalog`)

Canonical catalog documents conform to [contract.json](../../schemas/hardware-catalog/universal-hardware-catalog-model/contract.json) and [hardware_catalog_tables.sql](../../database/hardware_catalog/tables/hardware_catalog_tables.sql):

| Entity | ID Prefix / Key | Composite Uniqueness | Notes |
| --- | --- | --- | --- |
| `vendors` | `uad-hw-ven:<slug>` | `name` | Manufacturer identity with mandatory `evidence[]` |
| `product_families` | `product_family_id` (UUIDv5) | `(manufacturer_id, family_slug)` | Stable across renames; never shared across brands by text ([product-family-catalog.md](../planning/hardware-catalog/product-family-catalog.md)) |
| `products` | `uad-hw-prod:<vendor>/<slug>` | `(vendor_id, title)` | Category in `{cpu, gpu, memory, storage, motherboard, network, other}` |
| `revisions` | `uad-hw-rev:<vendor>/<model>/<rev>` | `(product_id, revision_label)` | `revision_status` is `evidenced` (non-null label) or `unresolved` (`revision_label: null`, max 1 per product) |
| `identifiers` | `uad-hw-idf:<slug>` | `(namespace, value)` | Governed `pci`, `usb`, `smbios_product` IDs pointing to one `product` or `revision` |
| `aliases` | `uad-hw-als:<slug>` | `(vendor_id, lower(alias))` | Raw + NFC-normalized forms, `target.entity_type` in `{model, family, manufacturer}`, validity window |
| `specifications` | `uad-hw-spec:<slug>` | `(subject_id, name)` | Normalized SI/IEC units, explicit `value_status` in `{published, measured, unknown}`, `evidence[]` |

---

## 3. Exact IDs, Family Aliases, and Resolution Ranking

### 3.1 Exact Identifier Formats

Identifiers must be normalized before lookup ([hardware_catalog_matching.py](../../packages/uad_hardware_catalog_matching/hardware_catalog_matching.py), [contract.json](../../schemas/hardware-catalog/universal-hardware-catalog-model/contract.json)):

- **PCI (`pci`):** Lowercase 4-hex `vendor_id:device_id` or `vendor_id:device_id:subsystem_vendor:subsystem_device` (`^[0-9a-f]{4}:[0-9a-f]{4}(:[0-9a-f]{4}:[0-9a-f]{4})?$`). Matched at **full registered specificity** — a subsystem mismatch falls back to non-resolving review rather than silently dropping the subsystem.
- **USB (`usb`):** Lowercase 4-hex `vendor_id:product_id` (`^[0-9a-f]{4}:[0-9a-f]{4}$`).
- **SMBIOS Product (`smbios_product`):** Product-level `type[124]:<manufacturer>|<product>` (`^type[124]:[^|]+\|[^|]+$`). Placeholder strings (`"To Be Filled By O.E.M."`, `"Not Specified"`, `"Default string"`, or empty string) never match (`outcome: "unmatched_placeholder"`, `method: "smbios_placeholder"`).

### 3.2 Family Aliases vs. Model Aliases

Governed aliases ([hardware-aliases.schema.json](../../schemas/hardware-catalog/hardware-aliases/hardware-aliases.schema.json), [hardware-aliases.md](../planning/hardware-catalog/hardware-aliases.md)) preserve `raw_form` alongside `normalized_form` (NFC-normalized, whitespace-collapsed, **preserving case and punctuation** so `GTX-7600 != GTX 7600` and `ZX-8000 != zx-8000`), and evaluate `validity.effective_from` / `effective_until` against `observed_at`:

| Alias Target (`target.entity_type`) | AliasStore Lookup | HardwareCatalogMatcher (`#600`) | Ingest Matcher (`#901`) |
| --- | --- | --- | --- |
| `model` (single active owner) | `resolved` | `resolved` (`method: "alias"`, `confidence: 0.5`) | `observed` (if single confirmed revision) |
| `family` or `manufacturer` | `resolved` to family/vendor ID | `unresolved_unknown` (`no_candidate` — family is not a specific model) | `unknown` (`alias_not_specific_to_model`, `catalog_id: null`) |
| Multiple owners (collision) | `ambiguous` (`multiple_candidates`) | `ambiguous` (`alias_collision`, all candidates kept) | `partial` (`alias_collision`, `catalog_id: null`) |
| Expired (`observed_at >= effective_until`) | `expired` (`alias_expired`) | Falls through -> `unresolved_unknown` | `unknown` (`alias_expired`, `catalog_id: null`) |

### 3.3 Deterministic Resolution Order and Revision Confidence

1. **Exact documented identifier (`identifier_exact`, confidence `1.0`):** Resolves when exactly one catalog subject matches. If multiple models or revisions share an identifier (`shared_identifier` / `ambiguous_revision`), resolution returns `ambiguous` with all candidates and `subject_id: null`.
2. **Bounded model alias (`alias`, confidence `0.5`):** Resolves only for a single active model-targeted alias; collisions return `ambiguous` (`alias_collision`).
3. **Name-only equality (`name_only`):** Never auto-resolves; yields `needs_review` with `confidence: null`.
4. **No candidate (`unresolved_unknown`, `no_candidate`):** Nothing is invented in `hardware_catalog`.

Revision resolution ([e08_wp23_revision_confidence.py](../../packages/uad_hardware_revision_confidence/e08_wp23_revision_confidence.py), [hardware-revisions.schema.json](../../schemas/hardware-catalog/hardware-revisions/hardware-revisions.schema.json)) evaluates each scope (`board`, `stepping`, `silicon`) independently:

- **Thresholds:** `verified_min = 0.90`, `qualified_min = 0.70`, `unverified_max = 0.85`, `contradiction_cap = 0.0`, `weak_model_only_cap = 0.0`, `unknown_cap = 0.0`.
- Weak model-only facts (`name_only`, `alias_only`) never qualify a revision (`disqualified_weak_model`, `0.0`).
- An exact model identifier resolves the model (`1.0`) while leaving an unsupported or uncertain stepping as `unknown_revision` (`0.0`).
- Conflicting provenance claims (e.g., `B0` vs. `B2`) cap confidence at `0.0` (`ambiguous_contradiction`) and preserve tied candidates without auto-merging.

---

## 4. Synthetic Hardware Resolution Samples (Source-Pinned)

The samples below replay directly against `HardwareCatalogMatcher`, `RevisionConfidenceEngine`, `HardwareIngestMatcher`, and `AliasStore` using [`hardware-model-revision-resolution.json`](../../tests/fixtures/catalog/e19-wp04/hardware-model-revision-resolution.json).

<!-- BEGIN resolution-summary -->
| Sample ID | Category | Matcher Outcome / Method | Revision Confidence Outcome | Ingest `catalog_id` / Quality |
| --- | --- | --- | --- | --- |
| `sample-exact-id-revision` | `exact` | `resolved` / `identifier_exact` (`1.0`) -> `uad-hw-rev:example-silicon/model-x200/1.0` | `resolved` (`1.0`, `verified`) | `uad-hw-rev:example-silicon/model-x200/1.0` / `observed` |
| `sample-ambiguous-shared-id` | `ambiguous` | `ambiguous` / `shared_identifier` (`null`) -> 2 tied models | `ambiguous_contradiction` (`0.0`, `conflicted`, `B0` vs `B2`) | `null` / `partial` (`shared_identifier_across_products`) |
| `sample-unmatched-unknown` | `unmatched` | `unresolved_unknown` / `no_candidate` (`null`, `[]`) | `disqualified_weak_model` (`0.0`, `disqualified`) | `null` / `unknown` (`no_candidate`) |
| `sample-family-alias-non-specific` | `family_alias` | `unresolved_unknown` / `no_candidate` (`AliasStore` -> `family`) | — | `null` / `unknown` (`alias_not_specific_to_model`) |
| `sample-exact-model-unknown-revision` | `unknown_revision` | `resolved` / `identifier_exact` (`1.0`) -> `uad-hw-rev:example-silicon/accelerator-g7/a0` | Model `resolved` (`1.0`); Revision `unknown_revision` (`0.0`) | — |
<!-- END resolution-summary -->

### 4.1 Exact Match Sample (`sample-exact-id-revision`)

<!-- BEGIN sample-exact-match -->
```json
{
  "observation_id": "obs-synthetic-exact-01",
  "name": "Model X200",
  "pci": {
    "vendor_id": "fff0",
    "device_id": "0200",
    "subsystem_vendor": "fff0",
    "subsystem_device": "0010"
  },
  "smbios": {
    "manufacturer": "Example Silicon",
    "product": "Model X200"
  }
}
```
<!-- END sample-exact-match -->

### 4.2 Ambiguous Match Sample (`sample-ambiguous-shared-id`)

<!-- BEGIN sample-ambiguous-match -->
```json
{
  "observation_id": "obs-synthetic-ambig-02",
  "name": "Shared Adapter",
  "usb": {
    "vendor_id": "fff1",
    "product_id": "0300"
  }
}
```
<!-- END sample-ambiguous-match -->

### 4.3 Unmatched Sample (`sample-unmatched-unknown`)

<!-- BEGIN sample-unmatched -->
```json
{
  "observation_id": "obs-synthetic-unmatched-03",
  "name": "Synthetic Unknown Adapter Z9",
  "pci": {
    "vendor_id": "fff9",
    "device_id": "9999"
  }
}
```
<!-- END sample-unmatched -->

### 4.4 Family Alias Sample (`sample-family-alias-non-specific`)

<!-- BEGIN sample-family-alias -->
```json
{
  "observation_id": "obs-synthetic-family-04",
  "name": "X200 Series",
  "now": "2026-12-01T12:00:00Z"
}
```
<!-- END sample-family-alias -->

---

## 5. Review Evidence Template for Hardware Specs (`UAD-E19-WP04-T01-ST01`)

Every populated specification in `hardware_catalog` must conform to [hardware-specifications/schema.v1.json](../../schemas/hardware-catalog/hardware-specifications/schema.v1.json) and record:

1. **Source (`source_id` + `evidence[]`)**: Non-empty `issuer_id`, `kind` (`publisher_document` for `published`, `measurement` for `measured`), `source`, `rights` (`cleared` with `terms`, or `synthetic`), `license_state`, `retrieved_at`, and `source_bytes_published: false`.
2. **Revision (`source_revision` + `revision_id`)**: Exact source document revision (e.g., `rev-2026.1`) and subject `revision_id` when revision-scoped.
3. **Confidence & Status (`confidence`, `status`)**: Explicit verification status (`verified`, `unverified`, or `unknown`) and numeric confidence (`0.0` when unsupported).
4. **Explicit Unknown Value:** When a spec is not supported by evidence, record `raw_value: null`, `normalized_value: null`, `status: "unknown"`, `confidence: 0.0`, and `family_average_used: false`. Never fill gaps from sibling products or include unit serial fields.

<!-- BEGIN spec-review-template -->
| `spec_name` | `spec_type` | `raw_value` / `raw_unit` | `normalized_value` / `normalized_unit` | `condition` | `source_id` | `source_revision` | `confidence` | `status` | `evidence[0].kind` / `rights` | Unit Serial Present |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `cores` | `count` | `8` `count` | `8` `count` | `{"sku_scope": "base_configuration"}` | `synthetic:example-silicon-datasheet` | `rev-2026.1` | `1.0` | `verified` | `publisher_document` / `synthetic` | Absent (`false`) |
| `base_frequency` | `frequency` | `null` `Hz` | `null` `Hz` | `{"clock_mode": "base"}` | `synthetic:example-silicon-datasheet` | `rev-2026.1` | `0.0` | `unknown` | `publisher_document` / `synthetic` | Absent (`false`) |
<!-- END spec-review-template -->

---

## 6. Offline Verification

Run the contract test suite and artifact validator from `<worktree>` using Python 3.12+ stdlib and synthetic fixtures only:

```bash
cd <worktree>
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/contracts/test_e19_wp04_document_model_revision_resoluti.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
```
