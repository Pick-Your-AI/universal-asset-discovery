# E06-WP02: Combined Hardware Discovery

Contract for `UAD-E06-WP02-T01` ([#441](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/441)). Unions identity-bound BOINC and Folding@home observations into one time-stamped hardware view per (tenant, device UUID), with separate source links and per-source retained field values. Adapters stay optional; either source alone forms the view. Passive Phase 1 only: synthetic replay through the #440 harness — no workload, credentials, live endpoints or execution claim. Implementation: `tests/integration/compute/combined-hardware-discovery/e06_combined_hardware_discovery.py`. Test suite: `tests/integration/compute/combined-hardware-discovery/test_e06_combined_hardware_discovery.py`. Fixtures: `tests/fixtures/uad/initial-inventory/combined-hardware-discovery.json`.

## 1. Input contract

`CombinedHardwareReplay.replay_adapters(tenant_id, generated_at, scenarios)` runs each adapter of the #440 harness (`BOINC_SPEC`, `FAH_SPEC`) with its **own** scenario — so each collector can be missing separately (`client_absent`, `access_denied`, …). Every admitted observation must satisfy #440's `preserve_provenance` (non-empty `device_uuid`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `adapter_version`, `schema_version`); non-conforming observations are rejected with `provenance_incomplete`, never dropped silently.

## 2. Output shape

`DeviceHardwareView{tenant_id, device_uuid, generated_at, source_links, fields}`:

- `source_links` — one `SourceLink{source_id, source_record_id, adapter_version, schema_version, observed_at, ingested_at}` per admitted source record; both BOINC and FAH links coexist.
- `fields` — per-field `FieldValue{value, source_id, source_record_id, observed_at}` tuples. Same-source re-observation replaces that source's entry; values from other sources are retained, so **field disagreements survive unmixed** (visible via `disagreements(tenant, uuid)`).

## 3. Hard rules

- **One view per (tenant, device UUID).** Views are keyed on the identity pair only.
- **Either source alone works.** An absent/unavailable adapter contributes nothing; the remaining source still forms the view.
- **Two distinct devices never collapse by hostname.** `hostname` is payload data, never an identity; different UUIDs produce different views even with identical hostnames.
- **Identical hostnames in separate tenants stay separate.** The tenant is part of the view key.
- **Replay same device twice** updates `generated_at` and re-admits observations; source records and per-source values are retained, not lost.
- **Passive boundaries.** Control traps stay empty, only allowlisted reads appear in the outbound log, and the fixture carries no workload/credential/live-endpoint/execution claim.

## 4. Fixture cases (`tests/fixtures/uad/initial-inventory/combined-hardware-discovery.json`)

| Case | Disposition |
| --- | --- |
| `chd-01-both-sources-union` | one view; boinc+fah links; `cpu_model` agrees (one value), `gpu_count` disagrees (both values retained; listed in disagreements) |
| `chd-02-boinc-alone` | FAH `client_absent`; view with boinc links only |
| `chd-03-fah-alone` | BOINC `client_absent`; view with fah links only |
| `chd-04-same-device-twice` | replay twice → one view, latest `generated_at`, both links and both gpu values retained |
| `chd-05-distinct-devices-same-hostname` | two UUIDs, identical hostname → two views |
| `chd-06-identical-hostnames-separate-tenants` | same UUID/hostname in tenants A and B → two views, one per tenant |
| `chd-07-provenance-preserved` | source link carries the original observed/ingested times, record id, adapter and schema versions |

## 5. Relation to the three collections

Views are unit-specific records and belong to `user_data`; hardware catalog linkage is out of scope here. All passive-discovery boundaries follow the [three collections](../../../architecture/three-collections.md) contract unchanged.

## 6. Enforcement

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/
```

Runs the full compute-tree suite (this contract plus the #440 adapter-integration and source-confidence suites) offline on synthetic data only.
