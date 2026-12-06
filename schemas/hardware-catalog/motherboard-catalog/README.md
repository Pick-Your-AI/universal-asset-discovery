# Motherboard Catalog Schema (`1.0.0`)

Contract for `UAD-E08-WP12-T01` ([#590](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/590)).
Catalogs motherboard models, documented PCB revisions, sockets, chipsets,
supported memory, and revision/firmware-scoped compatibility notes inside
`hardware_catalog`.

## Files

- `motherboard-catalog.v1.json` — JSON Schema (draft 2020-12) for a motherboard catalog record.
- `e08_wp12_motherboard_catalog.py` — Reference contract & store (`MotherboardCatalogStore`, `replay_fixture`, `find_forbidden_keys`, `has_unapproved_source_bytes`), Python 3.12+ stdlib only.
- `test_e08_wp12_motherboard_catalog.py` — Table-driven fixture replay and boundary/negative test suite over `tests/fixtures/uad/hardware-catalog/motherboard-catalog.json`.

## Core Invariants

1. **Collection Boundary (`hardware_catalog` only)**: Never stores `board_serial`, `host_asset_tag`, unit serials, device UUIDs, tenant/user IDs, or raw observations (`forbidden_unit_or_tenant_identifier`).
2. **Explicit PCB Revisions**: Model-level facts remain available when PCB revision is unknown; multiple PCB revisions under the same board marketing name remain distinct and never infer a default revision.
3. **Qualified Compatibility**: Compatibility notes require explicit `board_qualifier.pcb_revision` and `firmware_qualifier` (`firmware_vendor` + explicit version bound). Generic firmware support claims are refused (`missing_compatibility_qualifiers`).
4. **Explicit Unproven Specs & Licensing (Decision 5A)**: Specs carry `verification_state` (`verified`, `unverified`, `unknown`); records require rights-cleared `licensing` and `evidence`, and unapproved source bytes are never published (`unapproved_source_bytes_or_license`).

## Enforcement

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/hardware-catalog/motherboard-catalog/
```
