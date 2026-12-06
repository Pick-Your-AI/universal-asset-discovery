# Product Family Catalog (`UAD-E08-WP03-T01`)

Manufacturer-scoped canonical product families for the hardware catalog, with stable family UUIDs across renames, marketing aliases kept separate from canonical identity, and zero unit/tenant/serial fields.

- **Resolver**: [product_family_catalog.py](product_family_catalog.py)
- **Contract**: [schema.v1.json](schema.v1.json)
- **Tests**: [test_hardware_product_family_catalog.py](test_hardware_product_family_catalog.py)
- **Fixture**: [tests/fixtures/uad/hardware-catalog/product-family-catalog.json](../../../tests/fixtures/uad/hardware-catalog/product-family-catalog.json)
- **Planning spec**: [docs/planning/hardware-catalog/product-family-catalog.md](../../../docs/planning/hardware-catalog/product-family-catalog.md)

Key rules:

- Family IDs are uuid5 over manufacturer id plus family slug: stable across renames, never shared across brands based on text, and a rebrand is an explicit relationship between two distinct families.
- Effective names are as-of versioned; marketing series, microarchitecture and revision stay separate fields; a missing revision stays unresolved.
- Evidence is mandatory; hardware_catalog admission refuses tenant, serial, unit and device keys at any depth.
