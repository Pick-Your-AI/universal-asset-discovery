# Firmware Identification Schema (`1.0.0`)

Contract for `UAD-E08-WP15-T01` ([#593](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/593)).
Captures product-level firmware family, version, applicable hardware revisions,
unproven spec claims, and Decision 5A provenance inside `hardware_catalog`, while
keeping device-installed firmware strictly in `user_data`.

## Files

- `schema.v1.json` — JSON Schema (draft 2020-12) for `hardware_catalog` firmware release records and the `user_data` passive observation boundary shape.
- `e08_wp15_firmware_identification.py` — Reference contract and store (`FirmwareCatalogStore`, `replay_fixture`, `find_forbidden_keys`, `find_device_installed_keys`, `has_unapproved_source_bytes`), Python 3.12+ stdlib only.
- `test_e08_wp15_firmware_identification.py` — Table-driven fixture replay and positive/negative/boundary test suite over `tests/fixtures/uad/hardware-catalog/firmware-identification.json`.

## Core Invariants

1. **Collection Boundary (`hardware_catalog` vs `user_data`)**: `hardware_catalog` stores only product-level firmware family, version, applicable hardware revisions, and provenance. Device-installed firmware (`installed_version`, etc.) belongs only in `user_data` (`forbidden_device_installed_firmware` when submitted to `hardware_catalog`). Unit serials, asset tags, and raw observations are rejected at any depth (`forbidden_unit_or_tenant_identifier`).
2. **No Cross-Model Version Collision**: `firmware_release_id` is scoped deterministically (`uuid5`) by `(manufacturer_id, board_model_slug, firmware_family, version_normalized)`. Identical version text (e.g. `"1.2"`) across distinct manufacturers or board models never collides.
3. **Explicit Board Revision Applicability**: Compatible and incompatible hardware revisions are tracked explicitly; generic revision wildcards (`"any"`, `"all"`, `"*"`) and overlapping applicable/incompatible revisions are refused. Unlisted or incompatible revisions never resolve as applicable (`incompatible_board_revision`).
4. **Nullable Installed Version & Overflow Protection**: `user_data` passive identification (`identify_device_firmware`) accepts `installed_version: null` as `"unknown"` without mutating `hardware_catalog`, refuses oversized or integer-overflowing `installed_version` values (`installed_version_overflow`), and never issues flash or upgrade instructions (`flash_instruction_issued: false`, `auto_upgrade_recommended: false`, `upgrade_action: "none"`).
5. **Decision 5A Provenance & Source Bytes**: Unproven specs keep `verification_state` explicit; rights-cleared `licensing` and `evidence` are required; unapproved source bytes and unapproved licenses are refused (`unapproved_source_bytes_or_license`), with `source_bytes_published: false`.

## Enforcement

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q schemas/hardware-catalog/firmware-identification/
```
