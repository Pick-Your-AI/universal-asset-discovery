# Quickstart: Passive Discovery Walkthrough

This guide walks through the read-only inventory flow of universal-asset-discovery using only synthetic examples: BOINC and Folding@home hosts in three distinct states — **installed**, **absent**, and **unknown**. No real devices, live secrets, or workload opt-in shortcuts are involved anywhere in this guide.

**Passive-only invariant: no workload starts during inventory.** Every collector observes pre-existing sources and never installs, launches, benchmarks, or controls compute. Workload (compute) participation is a separate, explicitly consented opt-in that defaults to OFF (see [workload-consent](../planning/e05/workload-consent.md) and [consent-management](../planning/tenant-device/consent-management.md)).

## 1. The three states

### Folding@home v8.5 (Bastet)

The passive adapter reads the local snapshot at `ws://127.0.0.1:7396/api/websocket` and classifies the client ([client contract](../planning/e05/client.md)):

<!-- BEGIN fah-states -->
| Guide state | Sample evidence (synthetic) | Contract state |
| --- | --- | --- |
| installed | daemon installed, running, version 8.5.x, endpoint reachable | `ready` |
| absent | client not installed; no install attempted | `missing` |
| unknown | client present but the endpoint is not reachable; no legacy v7 fallback | `unavailable` |
<!-- END fah-states -->

### BOINC

The passive adapter reads a synthetic `get_host_info` GUI RPC reply ([CPU discovery contract](../planning/e04/cpu.md)):

<!-- BEGIN boinc-states -->
| Guide state | Sample evidence (synthetic) | Observed result |
| --- | --- | --- |
| installed | `<host_info>` reply with a recognizable vendor/model | CPU model and vendor recorded; `workload_executed` stays `False` |
| absent | no `<host_info>` element in the reply | parse error; treated as absent, no probe attempted |
| unknown | `<host_info>` reply present but with no recognizable fields | all fields stay `None` (unknown), nothing inferred |
<!-- END boinc-states -->

## 2. Sample screens (synthetic)

These are the exact sample payloads referenced in the state tables above. They are fabrications for the walkthrough; equivalent fixture-backed cases live under `tests/fixtures/planning/e04/` and `tests/fixtures/planning/e05/`.

### Folding@home — installed

<!-- BEGIN sample-fah-installed -->
```json
{"installed": true, "running": true, "version": "8.5.7", "reachable": true, "origin_rejected": false}
```
<!-- END sample-fah-installed -->

### Folding@home — absent

<!-- BEGIN sample-fah-absent -->
```json
{"installed": false, "running": false, "version": null, "reachable": false, "origin_rejected": false}
```
<!-- END sample-fah-absent -->

### Folding@home — unknown

<!-- BEGIN sample-fah-unknown -->
```json
{"installed": true, "running": true, "version": "8.5.7", "reachable": false, "origin_rejected": false}
```
<!-- END sample-fah-unknown -->

### BOINC — installed

<!-- BEGIN sample-boinc-installed -->
```xml
<host_info><p_vendor>GenuineIntel</p_vendor><p_model>synthetic-model-01</p_model><p_ncpus>8</p_ncpus></host_info>
```
<!-- END sample-boinc-installed -->

### BOINC — absent

<!-- BEGIN sample-boinc-absent -->
```xml
<boinc_gui_rpc_reply></boinc_gui_rpc_reply>
```
<!-- END sample-boinc-absent -->

### BOINC — unknown

<!-- BEGIN sample-boinc-unknown -->
```xml
<host_info></host_info>
```
<!-- END sample-boinc-unknown -->

## 3. Replaying the walkthrough (offline)

Run the merged contract tests that pin these states with synthetic fixtures:

```bash
cd <repository-root>
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/foldingathome/
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/boinc/cpu-discovery/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
```

The discovery pipeline behind these adapters is read-only end to end: `services/ingest/validate/`, `services/ingest/normalize/`, `services/ingest/dedup/`, and `services/ingest/provenance/` transform source payloads into the versioned observation envelope ([schemas/observations/v1.json](../../schemas/observations/v1.json)) while preserving raw lineage. Unit-specific records stay in `database/user_data/`; only product-level claims may enter `database/hardware_catalog/` and `database/software_catalog/` ([three collections](../architecture/three-collections.md)).

## 4. Collection opt-out

Collection is consent-scoped and reversible ([consent-management](../planning/tenant-device/consent-management.md)):

1. Passive discovery runs only under an active inventory consent grant.
2. Withdrawal is recorded at a timestamp and denies from that boundary onward.
3. The withdrawn grant record is retained for audit (no hard-delete path).
4. Export and deletion workflows are tenant-scoped and audit-logged.

Compute participation is never implied by inventory consent: an inventory grant never authorizes work execution, and the Folding@home workload opt-in stays `off` until an owner explicitly confirms it.

## 5. Phased availability

Availability follows the [delivery roadmap](../release/roadmap.md):

1. M1 — BOINC and Folding@home passive discovery with zero workload starts.
2. M2 — Fleet and osquery enrolled-host integration.
3. M3 — unified three-collection ingestion with cross-tenant isolation.
4. M4 — mobile and extended platform coverage.
5. M5 — API, dashboard, and consent workflows.
6. M6 — security, deletion/restore drills, and production readiness.

Alpha exercises synthetic and explicitly enrolled nonproduction inventories. Beta tests upgrade and rollback with a controlled cohort. Production follows backup, restore, privacy, and operational readiness evidence.

## 6. Where to go next

- [Threat model](../security/threat-model.md) — trust boundaries and the passive vs workload boundary.
- [Security architecture](../security/architecture.md) — service roles and schema/action matrix.
- [BOINC upstream](../planning/e04/upstream.md) and [Folding@home upstream](../planning/e05/upstream.md) — pinned upstream revisions.
