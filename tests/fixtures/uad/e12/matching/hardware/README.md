# E12-09 Synthetic Hardware Matching Fixtures (`UAD-E12-WP09-T01-ST01`)

Synthetic-only offline test fixtures and negative controls for [UAD-E12-WP09-T01-ST01](../../../../../../prompts/work-items/UAD-E12-WP09-T01-ST01.md) (#919), exercising the contract in `docs/architecture/contracts/e12-09-matching-hardware.md` against `services/ingest/matching/hardware/matching_hardware.py`.

## Files

- `cases.json`: Synthetic catalog, aliases, ingest revision table, and 30 cases covering models differing only by board revision, incomplete vendor and family aliases, exact PCI/USB/alias resolution, unconfirmed and mismatched revisions, alias expiry and collisions, name-only review, shared identifiers, disagreeing identifiers, and SMBIOS placeholders.
- `negative-controls.json`: Synthetic boundary controls (unit identifiers embedded in product fields, non-merging of ambiguous revisions, non-resolution of incomplete vendor aliases, required-field refusals) and rule-removal mutation controls.

All vendors (`ffff`), models, revisions, aliases, tenant/device/observation IDs, and unit identifiers (`SYNTHETIC-*`, `02:00:00:*`) are strictly synthetic (`"synthetic": true`).
