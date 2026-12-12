# Release Observation Dashboard Contract

- **Issue:** [UAD-E20-WP12-T01 (#1479)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1479) · subtasks [#1507](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1507) (`ST01`), [#1508](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1508) (`ST02`)
- **Parent:** [UAD-E20-WP12 (#1462)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1462)
- **Owner:** `RELEASE_MANAGER`
- **Dry-run ID:** `e20-wp12-synthetic-monitoring-001`
- **Evidence receipt:** [tests/fixtures/release/e20-wp12/receipt.json](../../tests/fixtures/release/e20-wp12/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp12_and_verify_release_observation_dashboard_contrac.py](../../tests/contracts/e20_wp12_and_verify_release_observation_dashboard_contrac.py) · [tests/contracts/test_e20_wp12_and_verify_release_observation_dashboard_contrac.py](../../tests/contracts/test_e20_wp12_and_verify_release_observation_dashboard_contrac.py)
- **Architectural & upstream references:** [three-collections.md](../architecture/three-collections.md), [e12-19-observability-metrics.md](../architecture/contracts/e12-19-observability-metrics.md), [telemetry.md](../security/telemetry.md), [consent.md](../security/consent.md), [versioning.md](./versioning.md), [rollback.md](./rollback.md), [docs/operations/monitoring.md](../operations/monitoring.md), [docs/operations/troubleshooting.md](../operations/troubleshooting.md)

> [!IMPORTANT]
> This dashboard contract and its accompanying receipt use **disposable synthetic evidence only**.
> Passing the synthetic monitoring controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_approval_allowed: false`).
> Payloads, UUIDs, per-device labels, and private inventory are never emitted by release metrics or alerts.

---

## 1. Architectural Boundaries and Privacy Invariants

1. **Three independent collections:** PostgreSQL keeps `user_data`, `hardware_catalog`, and `software_catalog` separate. Unit-specific records (devices, observations, physical serials if lawfully collected, and installations) stay inside `user_data` and never enter `hardware_catalog`, `software_catalog`, or release observation dashboards.
2. **Source lineage and explicit unverified fields:** Observation payloads preserve `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, and `normalized_value` inside `user_data`, keeping `catalog_id: null`, `match_confidence: null`, and `quality` markers explicit. Monitoring consumes aggregate outcomes only and never strips or emits raw evidence.
3. **Passive discovery separated from compute opt-in:** Passive discovery collectors require a separate, explicit `compute_participation` opt-in inside `user_data` before any workload execution (`passive_discovery_only: true`, `compute_opt_in_required: true`). Unauthorized or unconfirmed consent state is surfaced strictly via aggregate `consent_failures` counters.
4. **Zero per-device labels and zero sensitive disclosure:** Release monitoring metrics and emitted alerts permit only closed-set aggregate labels (`component`, `stage`, `source_namespace`, `error_class`, `compatibility_state`, `window_interval`, `environment`). Any per-device label, UUID, email, IPv4 address, credential, raw payload, or private inventory marker is refused fail-closed before emission.

---

## 2. Evidence Format and Disposition States

Every check in `tests/fixtures/release/e20-wp12/receipt.json` carries both `expected_disposition` and `actual_disposition` using four mutually exclusive states. An `observed_pass` is never inferred from silence, `not_run`, or `not_supported`:

| Disposition | Meaning | Receipt & Gate Effect |
| --- | --- | --- |
| `observed_pass` | Control executed against disposable synthetic inputs with verified output and zero sensitive disclosure | Required for every positive control |
| `expected_fail_blocked` | Negative control executed and confirmed to block fail-closed before emitting payloads or passing invalid state | Required for every negative control; a failed negative control blocks the entire receipt |
| `not_run` | Capability or live scrape path deferred in this offline synthetic phase | Must be documented in `non_covered_cases`; blocks operational approval |
| `not_supported` | Production cluster, live device telemetry, or operational approval claim outside work-item scope | Must be documented in `non_covered_cases`; rejected fail-closed if executed |

### Required Receipt Fields and Decision Rule

`evaluate_monitoring_receipt` independently compares this contract against `tests/fixtures/release/e20-wp12/receipt.json` and returns `verified` (`synthetic_monitoring_evidence_recorded_no_operational_approval`) only if **all** conditions hold:

1. **Identity & no-approval flags:** `owner == "RELEASE_MANAGER"`, non-empty `version` and `candidate_version`, `environment` in `{"local_lab_synthetic", "staging_disposable"}`, `operational_approval_granted === false`, and `implicit_approval_allowed === false`.
2. **Version & artifact digests:** 40-hex `source.commit_sha`; every pinned path in `input_digests` and `artifact_hashes` matches its SHA-256 digest on disk (`digest_mismatch` rejects immediately).
3. **Complete metric governance:** All 5 required signal categories (`ingestion_lag`, `error_rate`, `staleness`, `consent_failures`, `schema_compatibility`) are present in `metrics_contract` and match the normative table in §3 (`window`, `threshold`, `owner`, `linked_runbook`, closed-set labels).
4. **Independent scenario comparison:** Every check with an `input_scenario` is re-evaluated by `evaluate_dashboard_telemetry` and must match `expected_decision`, `observed_decision`, `expected_disposition`, and `actual_disposition`.
5. **Fail-closed negative & unknown handling:** Any negative control whose `actual_disposition != "expected_fail_blocked"`, any mismatch between `expected_disposition` and `actual_disposition`, or any unrecognized/unknown disposition token rejects the entire receipt.
6. **Explicit non-covered cases:** Every `not_run` and `not_supported` check is explicitly listed in `non_covered_cases`.

---

## 3. Release Observation Dashboard Metrics Contract

Each release monitoring metric binds a fixed evaluation `window`, numeric `threshold`, accountable role `owner`, `linked_runbook`, and closed-set `allowed_labels`. Series cardinality is capped at `128` (`series_overflow` counts dropped new series without labels).

<!-- BEGIN monitoring-metrics -->
| Metric ID | Signal Category | Component | Window | Threshold | Owner | Linked Runbook | Allowed Labels |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `uad_release_ingestion_lag_p95_seconds` | `ingestion_lag` | `ingest` | `300s` | `gt 30.0s` | `DATA_INGESTION_ENGINEER` | `docs/release/monitoring.md#runbook-ingestion-lag` | `component,stage,source_namespace,window_interval` |
| `uad_release_ingest_error_rate` | `error_rate` | `ingest` | `300s` | `gt 0.05` | `SRE_ENGINEER` | `docs/release/monitoring.md#runbook-error-rate` | `component,stage,error_class,window_interval` |
| `uad_release_source_staleness_seconds` | `staleness` | `collector` | `3600s` | `gt 3600.0s` | `COLLECTOR_RUNTIME_ENGINEER` | `docs/release/monitoring.md#runbook-source-staleness` | `component,source_namespace,window_interval` |
| `uad_release_consent_failures_total` | `consent_failures` | `consent_gate` | `300s` | `gte 1` | `PRIVACY_ENGINEER` | `docs/release/monitoring.md#runbook-consent-failures` | `component,source_namespace,error_class,window_interval` |
| `uad_release_schema_compatibility_failures_total` | `schema_compatibility` | `schema_registry` | `300s` | `gte 1` | `DATABASE_ENGINEER` | `docs/release/monitoring.md#runbook-schema-compatibility` | `component,compatibility_state,window_interval` |
<!-- END monitoring-metrics -->

### Finite Label Vocabulary

| Label Key | Closed-Set Allowed Values |
| --- | --- |
| `component` | `ingest`, `collector`, `consent_gate`, `schema_registry` |
| `stage` | `receive`, `validate_seal`, `persist_raw`, `queue_publish`, `normalize`, `project`, `dead_letter` |
| `source_namespace` | `boinc`, `fah`, `osquery`, `fleet`, `other` |
| `error_class` | `schema_violation`, `auth_failure`, `digest_mismatch`, `consent_denied`, `consent_revoked`, `consent_expired`, `retry_exhausted`, `store_unavailable`, `other` |
| `compatibility_state` | `compatible`, `additive_expand`, `incompatible_contract`, `retired_version`, `unknown_version` |
| `window_interval` | `300s`, `3600s` |
| `environment` | `local_lab_synthetic`, `staging_disposable` |

### Forbidden Labels and Disclosed Fields (Rejected Fail-Closed)

Metric labels and emitted alert bodies must never contain:
`device_id`, `device_uuid`, `tenant_id`, `user_id`, `subject_id`, `observation_id`, `receipt_id`, `source_record_id`, `source_id`, `serial_number`, `unit_serial`, `hostname`, `mac_address`, `ip_address`, `email`, `username`, `raw_value`, `normalized_value`, `private_inventory`, `command_line`, `window_title`, `free_form_label`, `payload`, `secret`, `token`, `password`, `api_key`.

---

## 4. Deterministic Evaluation Decision Matrix

`evaluate_dashboard_telemetry` evaluates scenarios in strict priority order:

| Priority | Rule | Condition | Decision | Disposition Class |
| --- | --- | --- | --- | --- |
| 1 | `scope_guard` | `environment` not in `{"local_lab_synthetic", "staging_disposable"}` | `block_out_of_scope` | `not_supported` |
| 2 | `input_integrity` | `input_digests_verified` is not `true` | `block_invalid_input` | `expected_fail_blocked` |
| 3 | `metric_governance` | Metric missing `window_seconds`, `threshold`, `owner`, or valid `linked_runbook` | `block_incomplete_metric_contract` | `expected_fail_blocked` |
| 4 | `unknown_contract` | Unknown `signal_category`, `compatibility_state`, or unrecognized disposition token | `block_unknown_contract` | `expected_fail_blocked` |
| 5 | `forbidden_label_guard` | Any metric label key is in `FORBIDDEN_LABEL_KEYS` or outside closed-set vocabulary | `block_forbidden_label` | `expected_fail_blocked` |
| 6 | `sensitive_disclosure_guard` | Candidate emitted payload/alert contains UUIDs, raw payloads, credentials, private inventory, or sensitive sentinel strings | `block_sensitive_disclosure` | `expected_fail_blocked` |
| 7 | `threshold_breach` | One or more metrics cross their threshold (`gt` or `gte`) and emitted alert passes redaction scan | `alert_fired_redacted` | `observed_pass` |
| 8 | `within_threshold` | All 5 signal metrics remain within thresholds with zero sensitive strings emitted | `healthy_no_alert` | `observed_pass` |

---

## 5. Linked Component Runbooks

<a id="runbook-ingestion-lag"></a>

### Runbook: Ingestion Lag {#runbook-ingestion-lag}
- **Metric:** `uad_release_ingestion_lag_p95_seconds` (`component: ingest`, `window: 300s`, `threshold: gt 30.0s`, `owner: DATA_INGESTION_ENGINEER`)
- **Action:** Inspect aggregate stage latency across `receive` -> `project` without logging `raw_value` or device UUIDs. Verify queue depth and downstream `user_data` write latency per [docs/operations/troubleshooting.md](../operations/troubleshooting.md) and [e12-19-observability-metrics.md](../architecture/contracts/e12-19-observability-metrics.md).

<a id="runbook-error-rate"></a>

### Runbook: Error Rate {#runbook-error-rate}
- **Metric:** `uad_release_ingest_error_rate` (`component: ingest`, `window: 300s`, `threshold: gt 0.05`, `owner: SRE_ENGINEER`)
- **Action:** Group `uad_ingest_errors_total` by closed-set `stage` and `error_class` (`schema_violation`, `digest_mismatch`, `retry_exhausted`). If regression follows a release transition, trigger the [rollback decision tree](./rollback.md) without inspecting unredacted user payloads.

<a id="runbook-source-staleness"></a>

### Runbook: Source Staleness {#runbook-source-staleness}
- **Metric:** `uad_release_source_staleness_seconds` (`component: collector`, `window: 3600s`, `threshold: gt 3600.0s`, `owner: COLLECTOR_RUNTIME_ENGINEER`)
- **Action:** Identify the overdue `source_namespace` (`boinc`, `fah`, `osquery`, `fleet`) from aggregate heartbeat age. Verify passive collector schedule and transport health without emitting hostnames or per-device inventory.

<a id="runbook-consent-failures"></a>

### Runbook: Consent Failures {#runbook-consent-failures}
- **Metric:** `uad_release_consent_failures_total` (`component: consent_gate`, `window: 300s`, `threshold: gte 1`, `owner: PRIVACY_ENGINEER`)
- **Action:** Verify passive discovery and `compute_participation` opt-in enforcement per [docs/security/consent.md](../security/consent.md). Confirm fail-closed denial held and zero unauthorized workloads started; never log `tenant_id`, `device_id`, or `subject_id` in alerts.

<a id="runbook-schema-compatibility"></a>

### Runbook: Schema Compatibility {#runbook-schema-compatibility}
- **Metric:** `uad_release_schema_compatibility_failures_total` (`component: schema_registry`, `window: 300s`, `threshold: gte 1`, `owner: DATABASE_ENGINEER`)
- **Action:** Inspect aggregate `compatibility_state` (`incompatible_contract`, `retired_version`, `unknown_version`) against [docs/release/versioning.md](./versioning.md) and [docs/release/migration.md](./migration.md). Halt rollout or execute [rollback](./rollback.md) before `N-1` readers break.

---

## 6. Synthetic Control Outcomes Recorded in Receipt

All controls in `tests/fixtures/release/e20-wp12/receipt.json` use synthetic inputs only (`operational_approval_granted: false`):

| Control ID | Kind | Expected Disposition | Actual Disposition | Decision |
| --- | --- | --- | --- | --- |
| `pos-healthy-baseline` | `positive` | `observed_pass` | `observed_pass` | `healthy_no_alert` |
| `pos-synthetic-counter-spike-alert` | `positive` | `observed_pass` | `observed_pass` | `alert_fired_redacted` |
| `pos-overdue-source-staleness-alert` | `positive` | `observed_pass` | `observed_pass` | `alert_fired_redacted` |
| `pos-consent-and-schema-compat-alerts` | `positive` | `observed_pass` | `observed_pass` | `alert_fired_redacted` |
| `neg-per-device-label-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_forbidden_label` |
| `neg-raw-payload-or-pii-leak-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_sensitive_disclosure` |
| `neg-missing-metric-governance-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_incomplete_metric_contract` |
| `neg-input-digest-mismatch` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_invalid_input` |
| `neg-unknown-signal-or-disposition` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unknown_contract` |
| `not-run-live-prometheus-grafana-scrape` | `deferred` | `not_run` | `not_run` | `null` |
| `not-supported-production-live-device-telemetry` | `out_of_scope` | `not_supported` | `not_supported` | `block_out_of_scope` |

---

## 7. Explicit Non-Covered Cases

The following cases are explicitly excluded from this synthetic verification receipt and remain unapproved for production operations:

- Live Prometheus / Grafana scraping, Alertmanager webhook delivery, and PagerDuty rotation bindings (`not_run` in offline synthetic phase; deferred to M6 live environment verification).
- Production cluster telemetry, real user accounts, enrolled physical devices, or BYOD telemetry (`not_supported` per `1A`/`2A` and work-item non-goals).
- Operational release sign-off (`operational_approval_granted` remains `false`; `implicit_approval_allowed` remains `false`).
