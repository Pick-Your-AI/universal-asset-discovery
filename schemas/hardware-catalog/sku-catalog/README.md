# SKU Catalog (`UAD-E08-WP05-T01`)

Documented commercial hardware SKU variants under functional product models, with market, capacity, OEM channel, and bundle qualifiers, explicit unproven specs and licensing states, curated publication, and zero unit/serial/listing/tenant fields.

- **Resolver**: [e08_sku_catalog.py](e08_sku_catalog.py)
- **Contract**: [sku-catalog.v1.json](sku-catalog.v1.json)
- **Tests**: [test_e08_sku_catalog.py](test_e08_sku_catalog.py)
- **Fixture**: [tests/fixtures/uad/hardware-catalog/sku-catalog.json](../../../tests/fixtures/uad/hardware-catalog/sku-catalog.json)
- **Planning spec**: [docs/planning/hardware-catalog/sku-catalog.md](../../../docs/planning/hardware-catalog/sku-catalog.md)

Key rules:

- Multiple SKUs can map to the same `model_id`; distinct market/regional, capacity, OEM channel, or bundle variants stay separate (`uuid5` over model and variant qualifiers) and are never collapsed.
- Replay/lookup normalizes leading/trailing and repeated internal whitespace without stripping regional suffixes or punctuation; undocumented regional suffixes and random unit or listing identifiers resolve to `unknown`.
- Unit serials, marketplace listing IDs, device/tenant keys, and raw source bytes are refused at any depth; `register_sku` also rejects serial-like or listing-ID-like SKU values.
- Unproven specs and licensing states remain explicit; publication requires curation and cleared/synthetic/non-rejected rights.
