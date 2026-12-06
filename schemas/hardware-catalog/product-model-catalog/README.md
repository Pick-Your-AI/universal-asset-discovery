# Product Model Catalog (`UAD-E08-WP04-T01`)

Functional model identities under a manufacturer and family for the hardware catalog, with evidence-backed part references, region-scoped naming, OEM relabel aliases and curated publication. Zero unit/tenant/serial fields.

- **Resolver**: [product_model_catalog.py](product_model_catalog.py)
- **Contract**: [model-catalog.v1.json](model-catalog.v1.json)
- **Tests**: [test_hardware_product_model_catalog.py](test_hardware_product_model_catalog.py)
- **Fixture**: [tests/fixtures/uad/hardware-catalog/product-model-catalog.json](../../../tests/fixtures/uad/hardware-catalog/product-model-catalog.json)
- **Planning spec**: [docs/planning/hardware-catalog/product-model-catalog.md](../../../docs/planning/hardware-catalog/product-model-catalog.md)

Key rules:

- Model ids are uuid5 over manufacturer, family and model slug: ambiguous plain labels under different families stay separate, never merged from text.
- Regional names are region-scoped labels; OEM relabels are evidence-backed aliases. Neither creates a new identity.
- Publishing requires a curated source and an explicit curation status; unpublished records keep unverified specs.
- hardware_catalog admission refuses tenant, serial, unit, device and raw observation keys at any depth.
