# catalog-ingestion

Catalog ingestion contract (UAD-E10-WP22-T01, #731). Standard library only, Python 3.12+.

- **Contract module**: [catalog_ingestion.py](catalog_ingestion.py)
- **Tests**: [test_catalog_ingestion.py](test_catalog_ingestion.py)
- **Schema**: [catalog-ingestion.schema.json](catalog-ingestion.schema.json)
- **Fixture**: [tests/fixtures/uad/software-catalog/catalog-ingestion.json](../../../tests/fixtures/uad/software-catalog/catalog-ingestion.json)
- **Planning spec**: [docs/planning/software-catalog/catalog-ingestion.md](../../../docs/planning/software-catalog/catalog-ingestion.md)

Rules: stage versioned publisher/package/source snapshots with checksums, mapping version, authorized redistribution policy and field-level provenance; only eligible rows promote; repeated inputs are idempotent; schema drift (`schema_drift`) and unknown licensing (`license_unknown`: missing or placeholder `redistribution_policy.license`) stage as quarantined and never promote; raw user records cannot promote; submitted, observed and inferred claims stay distinct; tenant/device/installation/serial/user keys are refused at any depth. This directory intentionally holds zero `__init__.py` files.
