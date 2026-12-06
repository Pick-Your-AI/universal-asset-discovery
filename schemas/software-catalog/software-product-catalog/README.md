# Software Product Catalog (`UAD-E10-WP02-T01`)

Software products under stable publisher evidence for the software catalog, with upstream projects, forks and downstream distributions as distinct durable identities. Zero device installation state.

- **Resolver**: [software_product_catalog.py](software_product_catalog.py)
- **Contract**: [software-product-catalog.schema.json](software-product-catalog.schema.json)
- **Tests**: [test_software_product_catalog.py](test_software_product_catalog.py)
- **Fixture**: [tests/fixtures/uad/software-catalog/software-product-catalog.json](../../../tests/fixtures/uad/software-catalog/software-product-catalog.json)
- **Planning spec**: [docs/planning/software-catalog/software-product-catalog.md](../../../docs/planning/software-catalog/software-product-catalog.md)

Key rules:

- Product ids are uuid5 over publisher id, product slug and product kind: the same title under two independent publishers, or the same slug as an upstream and a fork, yields distinct ids. A spoofed display name never merges identity.
- Forks, repacks and distributions record explicit lineage (`derived_from` + relationship); self-lineage is refused.
- Claims keep explicit origins (submitted/observed/inferred) and never alter identity.
- software_catalog refuses installation, device, tenant and user keys at any depth.
