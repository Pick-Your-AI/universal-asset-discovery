# Operations Runbook: Inventory Freshness & Passive Recovery Recipe

- **Work item:** [`UAD-E19-WP11-T01` (#1420)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1420) · parent [`UAD-E19-WP11` (#1398)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1398) · subtask [`UAD-E19-WP11-T01-ST01` (#1441)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1441)
- **Role / Owners:** `DOCUMENTATION_ENGINEER` (author) · `COLLECTOR_RUNTIME_ENGINEER` / `DATA_INGESTION_ENGINEER` / `SRE_ENGINEER` / `PRIVACY_ENGINEER` / `DATABASE_ENGINEER` (escalation owners)
- **Synthetic fixture:** [`tests/fixtures/operations/e19-wp11-operate-tabletop.json`](../../tests/fixtures/operations/e19-wp11-operate-tabletop.json)
- **Executable verifier & contract tests:** [`tests/contracts/e19_wp11_write_inventory_freshness_recove.py`](../../tests/contracts/e19_wp11_write_inventory_freshness_recove.py) · [`tests/contracts/test_e19_wp11_write_inventory_freshness_recove.py`](../../tests/contracts/test_e19_wp11_write_inventory_freshness_recove.py)
- **Related architecture & operations contracts:** [three-collections.md](../architecture/three-collections.md) · [monitoring.md](../operations/monitoring.md) · [troubleshooting.md](../operations/troubleshooting.md) · [release monitoring](../release/monitoring.md) · [incident-management.md](../release/incident-management.md) · [bounded operations logs](../release/emit-bounded-structured-operations-logs.md) · [low-cardinality metrics](../release/low-cardinality-operations-metrics.md)

> [!IMPORTANT]
> Every counter, log entry, alert rule, and tabletop walkthrough in this runbook uses **synthetic, source-pinned examples only** (`synthetic_only: true`, `operational_approval_granted: false`).
> Troubleshooting stays **strictly passive**: operators never inspect unredacted user payloads in shared logs, never escalate privileges on denied reads, and never start or resume BOINC or Folding@home compute workloads (`passive_discovery_only: true`, `compute_opt_in_required: true`).

---

## 1. Architectural Invariants & Passive Troubleshooting Scope

1. **Three independent PostgreSQL collections (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Unit-specific records (enrolled devices, platform-generated `device_id` UUIDs, tenant identifiers, consent grants, raw observations, and dead-letter quarantine metadata) remain **strictly inside `user_data`**.
   - `hardware_catalog` and `software_catalog` describe shared products/revisions/releases only and never receive unit identifiers, raw payloads, or operational incident rows.
2. **Source payload lineage & explicit unverified fields:**
   - Every observation inside `user_data` preserves `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, `match_confidence`, and explicit `unverified_fields`.
   - Freshness and parser troubleshooting reads aggregate stage counters and opaque `auditref://user_data/<record_class>/<hex>` pointers; operators never mutate raw evidence or silently promote unverified fields.
3. **Passive discovery separated from compute opt-in:**
   - Diagnostic recovery keeps `passive_discovery_only: true` and `compute_opt_in_default: false`.
   - A `compute_participation` opt-in requires a separate explicit consent grant with resource limits inside `user_data`. Recovery commands never invoke compute controls, attach projects, or run benchmarks.
4. **Approved internal evidence scope (`UAD-E19-WP11-T01-ST01`):**
   - Shared operations logs, dashboard metrics, and alert notifications omit `raw_value`, `raw_payload`, bare UUIDs (`device_id`, `tenant_id`, `source_id`, `observation_id`), `serial_number` / `unit_serial`, `hostname`, `mac_address`, `ip_address`, `email`, and credentials.
   - Restricted lineage stays inside `user_data` behind scoped authorization and is referenced in shared logs only via opaque `audit_ref` tokens.

---

## 2. Source-Pinned Contracts & Baseline Digests

All examples, thresholds, schemas, and escalation targets in this runbook are pinned to the repository artifacts below:

<!-- BEGIN pinned-sources -->
| Artifact Path | SHA-256 Digest | Role in This Runbook |
| --- | --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` | Defines `user_data`, `hardware_catalog`, `software_catalog` separation and canonical envelope |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` | Canonical v1 observation envelope required fields and explicit null match semantics |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` | Synthetic multi-source observation lineage reference |
| `ops/observability/log-schema.json` | `sha256:6c9c5ce89c44e0abbf54c4244e576b9aeef25f02f2a38e721efe91e41df6d31b` | Bounded structured operations log schema (`1.0.0`) with `audit_ref` and byte cap `2048` |
| `ops/observability/metrics-registry.yaml` | `sha256:3b0e8287f612fef283a73a6f81ae42ae9cff7082a9d6dcd0a6a9d72eeb4e351a` | Closed-set bounded metric families, `never_coerce_missing_to_zero`, and `lost_stale` policy |
| `ops/observability/alerts.yaml` | `sha256:4efdf255a010be8c5e7eea1c8d49301c3228345e47089dd2db67aa733a28aa7e` | Owner-routed service and privacy alert thresholds, windows, and `missing_or_stale` rules |
| `docs/operations/monitoring.md` | `sha256:da0b163b4de65194aa5a1a93f093c0d32db261c34d1d2ab9e54132a53e58d332` | Core aggregate monitoring signals and bounded-label requirement |
| `docs/operations/troubleshooting.md` | `sha256:4973bf23c197338415d35c0a872473a159d081f476a90fb274e458fc9ad70107` | Passive incomplete-inventory triage sequence and minimized support handoff |
| `docs/release/monitoring.md` | `sha256:b1edd5f07e42fa7645804737be469a23253840ef4eff38fef7f36dd628cb4eeb` | Release observation dashboard metrics (`uad_release_source_staleness_seconds`, consent, schema) |
| `docs/release/incident-management.md` | `sha256:ef694317567f107d231cad280346a77c22dc194523a994769c23dc3ff0c1eb57` | Severity SLAs, stale collector containment (`> 3600s`), and `compute_opt_in = false` stop criteria |
| `docs/release/emit-bounded-structured-operations-logs.md` | `sha256:b50a1b3cf0a920f72107169d7b0107a5a11e158751bcd67b51eff4c0bdf99b39` | Restricted lineage separation (`user_data_ref_only`) and fallback sink semantics |
| `docs/release/low-cardinality-operations-metrics.md` | `sha256:31d1bc098df928b42354221571f3735d1f193d5b316ef6bd0c834fc4f8b6dcb5` | Series cap (`512` global), forbidden unit identifiers, and `observed_zero` vs `lost_stale` |
<!-- END pinned-sources -->

---

## 3. Freshness & Status Semantics (`stale`, `denied`, `rejected`, `degraded`)

Operational dashboards and triage playbooks distinguish actively observed zeros from missing/stale telemetry, explicit permission denials, transient source unavailability, and permanent parser rejections. **Missing or stale signals are never coerced to zero and never reported healthy (`never_coerce_missing_to_zero: true`, `treat_missing_as_healthy: false`).**

<!-- BEGIN status-semantics -->
| Status Token | Meaning | Healthy Flag | Coerced to Zero | Passive Triage Rule |
| --- | --- | --- | --- | --- |
| `present` | Active collector or stage reported within its freshness TTL (`<= staleness_ttl_seconds`) | `true` | `false` | Confirm normal passive cadence; no operator action |
| `observed_zero` | Active reporter explicitly emitted `0` (e.g., empty `dead_letter` queue or `0` errors) | `true` | `false` | Distinct from missing data; do not page |
| `stale` | Previously active worker or source stopped reporting beyond TTL (`> 3600s` collector staleness or `lost_stale` metric), or consent policy version was superseded | `false` | `false` | Fence stale worker intake, verify passive collector schedule and transport, never report healthy |
| `missing_never_seen` | Expected baseline series has never been reported since startup | `false` | `false` | Verify collector/exporter registration without inventing synthetic zero samples |
| `denied` | OS/endpoint permission denied (e.g., macOS TCC, Windows hive access denied), consent revoked/missing (`CONSENT_REQUIRED`), source blocked (`DENIED_SOURCE`), or unauthorized compute attempt (`COMPUTE_OPT_IN_REQUIRED`) | `false` | `false` | Keep `elevated_attempted: false` and `is_defect: false`; record explicit unknown fields and request scoped permission/consent |
| `degraded` | Intermittent upstream source or sink transient failure (`timeout`, `connection_error`, `temporary_unavailable`, `store_unavailable`) | `false` | `false` | Classify as retryable with bounded jittered exponential backoff (`max_attempts = 5`, `base = 1.0s`, `cap = 60.0s`, `jitter = 0.25`) using same idempotency key |
| `rejected` | Permanent envelope/parser failure (`MALFORMED_EVENT`, `SCHEMA_VALIDATION_FAILED`, unsupported `schema_version`) | `false` | `false` | Route directly to `dead_letter` (`permanent_failure`) with `[REDACTED]` payload and preserve raw lineage in `user_data` |
<!-- END status-semantics -->

### Stale vs. Denied Decision Rules

1. **Stale collector / worker (`stale` / `lost_stale`):**
   - Triggered when `uad_release_source_staleness_seconds > 3600.0` (boundary: `<= 3600.0` is within window; `3601.0` breaches) or `uad_ops_series_presence_state{missingness_state="lost_stale"} >= 1`.
   - Check whether the source is legitimately idle (`idle_source_policy.suppress_when_source_idle: true`) vs. a previously active worker whose heartbeat stopped beyond `staleness_ttl_seconds`.
   - Keep `compute_opt_in = false` during containment and recovery.
2. **Denied status (`denied` / `permission_denied` / `CONSENT_REQUIRED`):**
   - Triggered when passive collection encounters OS access limits (`os_permission_limited`) or when `passive_discovery` / `compute_participation` consent is `missing`, `pending`, `revoked`, `expired`, or `stale`.
   - **Never attempt privilege escalation** (`elevated_attempted: false`) and never classify an OS permission denial as a software defect (`is_defect: false`).
   - If `compute_participation` is unconfirmed (`compute_opt_in: false`), all workload actions emit `outcome: "denied"` and `error_code: "COMPUTE_OPT_IN_REQUIRED"` while passive discovery continues under its own grant.

---

## 4. Sample Bounded-Cardinality Counters (Synthetic)

Every operational counter uses only closed-set labels from `ops/observability/metrics-registry.yaml` and `docs/release/monitoring.md`. Forbidden unit/tenant keys (`tenant_id`, `device_id`, `device_uuid`, `user_id`, `source_id`, `source_record_id`, `observation_id`, `receipt_id`, `serial_number`, `unit_serial`, `hostname`, `raw_value`) are rejected fail-closed.

<!-- BEGIN sample-counters -->
| Metric Name | Signal Role | Allowed Labels | Sample Synthetic Observation | Triage Interpretation |
| --- | --- | --- | --- | --- |
| `uad_release_source_staleness_seconds` | Source/worker freshness age | `component,source_namespace,window_interval` | `5400.0` (`component="collector",source_namespace="boinc",window_interval="3600s"`) | Exceeds `3600.0s` threshold; worker `stale` |
| `uad_ops_series_presence_state` | Missingness vs. active zero | `metric_family,missingness_state` | `1` (`metric_family="uad_ops_ingestion_outcomes_total",missingness_state="lost_stale"`) | Active series dropped past `staleness_ttl_seconds` |
| `uad_ops_ingestion_outcomes_total` | Stage outcome counts | `stage,outcome,source_namespace` | `14` (`stage="validate_seal",outcome="rejected",source_namespace="osquery"`) | Parser or schema rejections at `validate_seal` |
| `uad_ops_source_capability_total` | Capability & denial state | `source_namespace,capability_category,capability_state` | `3` (`source_namespace="osquery",capability_category="passive_discovery",capability_state="denied"`) | Permission-denied passive read without escalation |
| `uad_ops_queue_depth` | Queue backlog & DLQ depth | `queue_name,queue_state` | `12` (`queue_name="ingest_raw",queue_state="retry_backoff"`) | Transient source retries bounded in backoff |
| `uad_ops_stage_latency_seconds` | Stage p95 duration | `stage,source_namespace` | `0.42` (`stage="normalize",source_namespace="fah"`) | Normal stage processing latency |
<!-- END sample-counters -->

### Sample Synthetic Prometheus Exposition (Tenant-Safe)

```text
# HELP uad_release_source_staleness_seconds Age in seconds since last verified passive heartbeat.
# TYPE uad_release_source_staleness_seconds gauge
uad_release_source_staleness_seconds{component="collector",source_namespace="boinc",window_interval="3600s"} 5400.0
# HELP uad_ops_series_presence_state Series liveness classification separating observed_zero from lost_stale.
# TYPE uad_ops_series_presence_state gauge
uad_ops_series_presence_state{metric_family="uad_ops_ingestion_outcomes_total",missingness_state="lost_stale"} 1
# HELP uad_ops_queue_depth Current bounded queue depth; 0 is observed_zero, missing is unreported or stale.
# TYPE uad_ops_queue_depth gauge
uad_ops_queue_depth{queue_name="dead_letter",queue_state="dead_lettered"} 0
uad_ops_queue_depth{queue_name="ingest_raw",queue_state="retry_backoff"} 12
# HELP uad_ops_ingestion_outcomes_total Bounded count of ingestion outcomes without tenant or device labels.
# TYPE uad_ops_ingestion_outcomes_total counter
uad_ops_ingestion_outcomes_total{stage="validate_seal",outcome="rejected",source_namespace="osquery"} 14
# HELP uad_ops_source_capability_total Aggregate source capability counts without unit identifiers.
# TYPE uad_ops_source_capability_total counter
uad_ops_source_capability_total{source_namespace="osquery",capability_category="passive_discovery",capability_state="denied"} 3
```

---

## 5. Tenant-Safe Operations Logs & Redaction Checklist (`UAD-E19-WP11-T01-ST01`)

All troubleshooting log examples follow `ops/observability/log-schema.json` (`schema_version: "1.0.0"`, UTC `Z` timestamp, scoped `correlation_id`, optional `audit_ref`, single-line scrubbed `message <= 256` chars, and `bounded_context` with `passive_discovery_only: true` and `byte_size <= 2048`).

<!-- BEGIN log-redaction-checklist -->
| Check ID | Scope Rule | Allowed Representation | Forbidden Content (Fail Closed) |
| --- | --- | --- | --- |
| `redacted_device_id` | Never log bare device UUIDs in shared ops logs | `corr:<scope>:<16..32 hex>` or `<uuid>` | Raw `device_id` / `device_uuid` UUID strings |
| `omitted_raw_payload` | Keep raw payloads inside `user_data` only | `auditref://user_data/<record_class>/<16..32 hex>` (`collection_boundary: "user_data_ref_only"`) | `raw_value`, `raw_payload`, XML `<host_info>`, unredacted JSON bodies |
| `omitted_tenant_id` | Never expose tenant or user identifiers in shared ops logs | Aggregate `source_namespace` and `environment` only | `tenant_id`, `org_id`, `user_id`, `subject_id` |
| `omitted_unit_serials` | Never emit hardware/host unit identifiers | Product/family catalog class only after verification | `serial_number`, `unit_serial`, `hostname`, `mac_address`, `ip_address` |
| `scrubbed_credentials` | Scrub secrets and credential patterns on all paths | `<redacted>` / `<redacted_token>` / `<redacted_key>` | `password=`, `token=`, `api_key=`, `bearer `, JWTs, PEM private keys |
| `passive_boundary_preserved` | Keep discovery passive during troubleshooting | `passive_discovery_only: true`, `compute_opt_in_granted: false` | Any workload execution trigger or `passive_discovery_only: false` |
<!-- END log-redaction-checklist -->

### Sample Tenant-Safe Structured Log Snippets (Synthetic)

#### Example A — Stale Worker (`tabletop-01-stale-worker`)

```json
{
  "schema_version": "1.0.0",
  "timestamp_utc": "2026-12-07T18:00:00.000000Z",
  "component": "collector",
  "severity": "WARN",
  "error_code": "SINK_UNAVAILABLE",
  "correlation_id": "corr:collector:1122334455667788aabbccdd",
  "audit_ref": "auditref://user_data/stale_worker/00112233445566778899aabb",
  "outcome": "degraded",
  "message": "passive worker heartbeat stale beyond 3600s threshold; worker fenced without payload dump",
  "bounded_context": {
    "stage": "discovery",
    "source_namespace": "boinc",
    "environment": "local_lab_synthetic",
    "collection_boundary": "user_data_ref_only",
    "passive_discovery_only": true,
    "compute_opt_in_granted": false,
    "unverified_fields_preserved": true,
    "sink_status": "active",
    "redaction_applied": true,
    "truncated": false,
    "byte_size": 468
  }
}
```

#### Example B — Intermittent Source & Denied Probe (`tabletop-02-intermittent-source`)

```json
{
  "schema_version": "1.0.0",
  "timestamp_utc": "2026-12-07T18:05:00.000000Z",
  "component": "collector",
  "severity": "WARN",
  "error_code": "DENIED_SOURCE",
  "correlation_id": "corr:discovery:2233445566778899aabbccdd",
  "audit_ref": "auditref://user_data/intermittent_source/11223344556677889900aabb",
  "outcome": "denied",
  "message": "intermittent source timeout and passive read denied without elevation; retry_backoff active",
  "bounded_context": {
    "stage": "receive",
    "source_namespace": "fah",
    "environment": "local_lab_synthetic",
    "collection_boundary": "user_data_ref_only",
    "passive_discovery_only": true,
    "compute_opt_in_granted": false,
    "unverified_fields_preserved": true,
    "sink_status": "active",
    "redaction_applied": true,
    "truncated": false,
    "byte_size": 472
  }
}
```

#### Example C — Parser Failure Quarantined to Dead Letter (`tabletop-03-parser-failure`)

```json
{
  "schema_version": "1.0.0",
  "timestamp_utc": "2026-12-07T18:10:00.000000Z",
  "component": "ingest",
  "severity": "ERROR",
  "error_code": "MALFORMED_EVENT",
  "correlation_id": "corr:ingest:3344556677889900aabbccdd",
  "audit_ref": "auditref://user_data/malformed_event/2233445566778899aabbccdd",
  "outcome": "rejected",
  "message": "parser failure at validate_seal routed to dead_letter; raw_value kept in user_data",
  "bounded_context": {
    "stage": "validate_seal",
    "source_namespace": "osquery",
    "environment": "local_lab_synthetic",
    "collection_boundary": "user_data_ref_only",
    "passive_discovery_only": true,
    "compute_opt_in_granted": false,
    "unverified_fields_preserved": true,
    "sink_status": "active",
    "redaction_applied": true,
    "truncated": false,
    "byte_size": 465
  }
}
```

---

## 6. Passive Recovery Decision Tree & Alert Escalation

```mermaid
flowchart TD
    S["Operational Signal Observed (Counter / Log / Alert)"] --> P{"Passive-only & redacted<br/>evidence scope verified?"}
    P -- "no (raw payload or unit ID exposed)" --> ESC_PRIV["Page PRIVACY_ENGINEER<br/>(UnsafeExportMarkerDetected)"]
    P -- "yes" --> T{"Failure classification?"}
    T -- "stale worker (> 3600s / lost_stale)" --> A1["Fence stale collector intake;<br/>keep compute_opt_in=false;<br/>inspect passive schedule & transport"]
    A1 --> E1["Escalate to COLLECTOR_RUNTIME_ENGINEER<br/>(SourceStalenessExceeded)"]
    T -- "denied (permission_denied / consent)" --> A2["Keep elevated_attempted=false & is_defect=false;<br/>preserve unverified fields;<br/>request scoped permission or consent"]
    A2 --> E2["Route to SUPPORT_TRIAGE_ONCALL / PRIVACY_ENGINEER"]
    T -- "intermittent source (timeout / unavailable)" --> A3["Allow bounded jittered retry_backoff<br/>(max_attempts=5, same idempotency key)"]
    A3 --> E3{"Sustained >= 3 windows?"}
    E3 -- "yes" --> E3P["Escalate to DATA_INGESTION_ENGINEER<br/>(SustainedIngestionFailures)"]
    E3 -- "no" --> OK["Auto-resolve on recovery window"]
    T -- "parser failure (MALFORMED_EVENT)" --> A4["Route to dead_letter (permanent_failure);<br/>keep raw lineage in user_data via audit_ref & [REDACTED] in DLQ"]
    A4 --> E4["Escalate to DATA_INGESTION_ENGINEER / DATABASE_ENGINEER<br/>for schema/adapter fix + approved requeue"]
```

### Alert Escalation Matrix

<!-- BEGIN alert-escalation -->
| Alert Rule / Signal | Condition & Window | Severity | Owner | Owner Route / Linked Runbook | Deduplication & Recovery |
| --- | --- | --- | --- | --- | --- |
| `SourceStalenessExceeded` | `uad_release_source_staleness_seconds > 3600.0s` or `lost_stale` beyond TTL | `high` | `COLLECTOR_RUNTIME_ENGINEER` | `docs/release/monitoring.md#runbook-source-staleness` | Suppress idle sources; emit recovery when fresh heartbeat arrives |
| `SustainedIngestionFailures` | `uad_ops_ingestion_failure_ratio > 0.05` (`min_active_events: 10`) across `3 x 300s` (`600s`) | `critical` | `DATA_INGESTION_ENGINEER` | `route://ops/ingest-service-alerts` | Deduplicate by `(component, source_namespace, stage)`; resolve at `<= 0.02` for `2` windows |
| `QueueSaturation` | `uad_ops_queue_depth >= 1000` across `3 x 300s` (`600s`) | `high` | `SRE_ENGINEER` | `route://ops/queue-service-alerts` | Deduplicate by `(component, queue_name)`; resolve at `<= 500` for `2` windows |
| `UnsafeExportMarkerDetected` | `uad_ops_unsafe_export_marker_total >= 1` within `60s` | `critical` | `PRIVACY_ENGINEER` | `route://ops/privacy-export-alerts` | Immediate fail-closed block; resolve at `0` for `2` consecutive windows |
| `StaleBackupSignal` | `uad_ops_backup_last_verified_age_seconds > 93600s` across `2 x 900s` | `high` | `DATABASE_ENGINEER` | `route://ops/database-backup-alerts` | Deduplicate by `(component, backup_tier)`; resolve at `<= 86400s` |
| `ConsentOrPermissionDenied` | `uad_release_consent_failures_total >= 1` or `capability_state="denied"` | `warning` | `PRIVACY_ENGINEER` | `docs/release/monitoring.md#runbook-consent-failures` | Verify fail-closed denial held; zero escalation for `os_permission_limited` |
<!-- END alert-escalation -->

---

## 7. Three Tabletop Diagnostic Fixtures & Chosen Next Steps

The three synthetic tabletop scenarios below are pinned in [`tests/fixtures/operations/e19-wp11-operate-tabletop.json`](../../tests/fixtures/operations/e19-wp11-operate-tabletop.json) and verified offline by [`tests/contracts/test_e19_wp11_write_inventory_freshness_recove.py`](../../tests/contracts/test_e19_wp11_write_inventory_freshness_recove.py):

<!-- BEGIN tabletop-exercises -->
| Scenario ID | Failure Mode | Primary Signal | Status & Error Code | Escalation Owner | Chosen Next Steps (Passive Only) |
| --- | --- | --- | --- | --- | --- |
| `tabletop-01-stale-worker` | `stale_worker` | `uad_release_source_staleness_seconds = 5400.0` (`lost_stale`) | `stale` / `SINK_UNAVAILABLE` | `COLLECTOR_RUNTIME_ENGINEER` | 1) Fence stale BOINC passive collector intake; 2) Keep `compute_opt_in = false`; 3) Check passive service schedule and read-only transport without inspecting `raw_value`; 4) Escalate to `COLLECTOR_RUNTIME_ENGINEER` via `docs/release/monitoring.md#runbook-source-staleness` |
| `tabletop-02-intermittent-source` | `intermittent_source` | `uad_ops_queue_depth{queue_state="retry_backoff"} = 12` + `capability_state="denied"` | `degraded` / `DENIED_SOURCE` | `DATA_INGESTION_ENGINEER` | 1) Retain message in bounded jittered `retry_backoff` (`max_attempts = 5`) with identical idempotency key; 2) Keep `elevated_attempted = false` on denied OS probes; 3) Verify passive Folding@home snapshot endpoint read-only; 4) Escalate to `DATA_INGESTION_ENGINEER` (`route://ops/ingest-service-alerts`) if sustained across `3 x 300s` windows |
| `tabletop-03-parser-failure` | `parser_failure` | `uad_ops_ingestion_outcomes_total{stage="validate_seal",outcome="rejected"} = 14` | `rejected` / `MALFORMED_EVENT` | `DATA_INGESTION_ENGINEER` | 1) Quarantine malformed event in `dead_letter` (`permanent_failure`, `[REDACTED]`, `payload_digest`); 2) Preserve raw lineage and `unverified_fields` inside `user_data` (`catalog_id: null`); 3) Review `schema_version` and parser rule via `audit_ref`; 4) Require corrected artifact before operator-approved requeue (`requeue_attempts <= 3`) |
<!-- END tabletop-exercises -->

---

## 8. Offline Verification

Run the contract suite, artifact validator, and preflight audit from `<worktree>`:

```bash
cd <worktree>
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e19_wp11_write_inventory_freshness_recove.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
