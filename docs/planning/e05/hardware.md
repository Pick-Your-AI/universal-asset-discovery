# Folding@home Hardware Metadata (`UAD-E05-WP08-T01`)

Status: Versioned contract `1.0.0` — implementation in [`collectors/foldingathome/hardware-metadata/`](../../../collectors/foldingathome/hardware-metadata/).

## 1. Purpose

Normalize the reported CPU / GPU / PCI / memory / OS metadata from the passive
Bastet `info` branch into two scopes: **device-local claims** (for `user_data`,
with provenance) and **public catalog facts** (for `hardware_catalog`, sanitized).
Unit IDs, serials, usernames, account IDs, and raw network attributes never
reach the shared catalog.

## 2. Typed claims and catalog facts

`normalize_hardware()` produces a
[`HardwareMetadata`](../../../collectors/foldingathome/hardware-metadata/fah_hardware_metadata.py)
with:

- `claims` — device-local `HardwareClaim` records (`kind`, `field`, `value`,
  `unit`, `source_field`, `source_value`, `unverified`).
- `catalog_facts` — sanitized dicts (`kind: cpu|os|gpu`) holding only product
  facts (architecture, brand, logical processor count, OS name/version, GPU
  vendor/device/PCI/VRAM bytes).
- `unknown_fields` — fields absent from the source.

| Scope | What it may contain |
| --- | --- |
| Device-local claims (`user_data`) | Full provenance, raw values, units |
| Public catalog facts (`hardware_catalog`) | Product facts only — no unit/serial/account/network identity |

## 3. Redaction

`assert_catalog_admissible()` fails closed when a catalog fact carries any
`FORBIDDEN_CATALOG_KEYS` entry (`serial_number`, `uuid`, `device_id`,
`tenant_id`, `account_id`, `username`, `hostname`, `ip_addr`, `mac_addr`,
`raw_value`, …). A synthetic serial on a GPU is therefore dropped from its
catalog fact.

## 4. Overflow, missing values, and provenance

- **Overflow:** VRAM bytes are parsed as arbitrary-precision `int` (never
  truncated or rounded); a value beyond 32-bit is preserved exactly.
- **Missing values:** absent fields become `None` and are listed in
  `unknown_fields`.
- **Provenance / unverified:** every claim is `unverified=True` and records
  `source_field` + `source_value`.

## 5. Passive boundary

`workload_executed` is always `False`; the snapshot is validated fail-closed
via the sibling `client.validate_state_snapshot` (#384).

## 6. Synthetic verification

The fixture [`tests/fixtures/planning/e05/hardware.json`](../../../tests/fixtures/planning/e05/hardware.json)
covers full metadata, overflow VRAM, missing values, and serial redaction,
verified by
[`collectors/foldingathome/hardware-metadata/test_fah_hardware_metadata.py`](../../../collectors/foldingathome/hardware-metadata/test_fah_hardware_metadata.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/foldingathome/hardware-metadata/
```

## 7. Dependencies

- **#414 (F@h CPU detection)** and **#416 (F@h GPU detection)** — supply the
  parsed `info` CPU fields and GPU descriptors this contract normalizes.
