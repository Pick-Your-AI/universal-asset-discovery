# Universal hardware catalog model (UAD-E02-WP04-T01, #239)

Status: proposed, version 1.0.0. Sources: [three collections](../../../docs/architecture/three-collections.md), [hardware catalog](../../../docs/data-model/hardware-catalog.md), [ADR 0001](../../../docs/adrs/0001-separate-collections.md). Depends on the three-collection contract (#235).

- [`contract.json`](contract.json): entities, keys, identifier patterns, units, required specifications and forbidden fields.
- [`hardware_catalog.py`](hardware_catalog.py): standard-library validator (Python 3.12+).
- [`test_hardware_catalog.py`](test_hardware_catalog.py): tests, including negative controls.

The catalog describes products and evidenced revisions, never physical units.

## Entities and composite keys

| Entity | Unique key | Notes |
|---|---|---|
| `vendors` | `id` | |
| `products` | `vendor_id` + `title` | Equal titles across vendors are different products. `category`: cpu, gpu, memory, storage, motherboard, network, other. |
| `revisions` | `product_id` + `revision_label` (evidenced) | `revision_status` `evidenced` needs a label; `unresolved` has `revision_label: null` (never guessed), at most one per product. |
| `identifiers` | `namespace` + `value` | Governed: one identifier maps to exactly one product or revision. Matching evidence only, never unit identity. |
| `aliases` | `vendor_id` + alias (case-insensitive) | An alias may not repeat or equal another product's title within the vendor. |
| `specifications` | `subject_id` + `name` | On a product or a revision. |

Identifier forms: `pci` = lowercase `vvvv:dddd[:ssss:ssss]`; `usb` = lowercase `vvvv:pppp`; `smbios_product` = `type1|type2|type4:<manufacturer>|<product>` (product-level fields only; no serial, UUID or asset-tag fields).

## Normalized units and explicit unknowns

| Specification | Unit |
|---|---|
| `cores`, `threads`, `compute_units` | `count` |
| `base_frequency`, `max_frequency` | `Hz` |
| `cache_l2`, `cache_l3`, `memory_size` | `byte` |
| `tdp` | `W` |

- `value_status`: `published` (needs `publisher_document` evidence), `measured` (needs `measurement` evidence), or `unknown` (value `null`).
- A missing value is an explicit `unknown` row, never an absent row: every `cpu` needs `cores`, `threads`, `base_frequency`; every `gpu` needs `memory_size`, `compute_units`.

## Rights-cleared provenance

Every record carries evidence items with `kind`, `source`, `rights`, `terms` and `retrieved_at`. `rights` must be `cleared` (with `terms`, for example an SPDX id) or `synthetic`. `not_cleared` and `unknown` evidence is rejected. This implements the rights-cleared seed rule proposed as decision 5A (not yet accepted on `main`).

## No unit data

No record may contain `tenant_id`, `user_id`, `device_id`, `device_uuid`, `enrollment_id`, `observation_id`, `installation_id`, `hostname`, `mac_address`, `asset_tag`, `system_uuid`, `smbios_uuid`, `raw_value` or `raw_payload`, or any key containing `serial`, at any depth.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/hardware-catalog/universal-hardware-catalog-model/
python3 -B schemas/hardware-catalog/universal-hardware-catalog-model/hardware_catalog.py tests/fixtures/planning/e02/hardware-catalog.json
```

Synthetic only. Not verified: PostgreSQL tables, real PCI/USB registry data, unit conversion from source formats.
