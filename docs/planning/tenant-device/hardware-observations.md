# Hardware Observations (`UAD-E07-WP10-T01`)

- **Issue:** [#515](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/515)
- **Contract:** `schemas/user-data/hardware-observations/`
- **Fixture:** `tests/fixtures/uad/tenant-device/hardware-observations.json` (synthetic only, zero secrets)
- **Depends on:** [device observations](device-observations.md) (#514)

## 1. Purpose

Attach typed hardware facts and nullable catalog revision pointers to tenant/device observations inside `user_data`. Every fact keeps its own provenance and verification state; unmatched catalog lookups leave the pointer null and the observation survives; serial-like data is excluded by default and is redacted at the catalog boundary.

## 2. Input contract

<!-- BEGIN input -->
| Field | Meaning |
| --- | --- |
| observation_id | stable synthetic observation id |
| tenant_id | owning tenant (scope boundary) |
| device_uuid | owning device |
| facts[] | typed facts: `field`, `value`, `verification_state`, `unit?`, `match_confidence?`, `slot?`, plus per-fact provenance `source_id` / `source_record_id` / `observed_at` |
<!-- END input -->

Known typed fields: `cpu.vendor`, `cpu.model`, `cpu.logical_processors` (int), `cpu.fpops` (float), `memory.bytes` (int), `gpu.vendor`, `gpu.model`, `gpu.vram_bytes` (int), `disk.total_bytes` (int). Unknown fields stay unverified/unknown — never coerced.

## 3. Output shape and dispositions

<!-- BEGIN output -->
| Disposition | Meaning |
| --- | --- |
| accepted | fact set stored with per-field provenance and confidence |
| refused: serial_like_field_excluded | serial-like / unit-identifying field at admission |
| refused: fact_type_mismatch | known typed field with a wrong value type |
| refused: missing_fact_provenance | fact without provenance, or non-null value missing |
| pointer exact | one catalog revision matches: pointer set with confidence |
| pointer no_match | zero matches: pointer null, observation survives |
| pointer ambiguous | several matches: pointer null, never guessed |
<!-- END output -->

## 4. Catalog boundary

`to_catalog_projection` emits product-level facts and pointers only: serial-like fields, device/tenant identifiers, and raw observation data are redacted and never enter `hardware_catalog`/`software_catalog`.

## 5. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/user-data/hardware-observations/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
