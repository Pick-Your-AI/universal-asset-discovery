# Explicit Consent Binding for Collection and Execution (`UAD-E16-WP07-T01`)

- **Issue:** [#1209](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1209) (Parent: `UAD-E16-WP07` / [#1193](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1193); Subtasks: `UAD-E16-WP07-T01-ST01` / [#1227](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1227), `UAD-E16-WP07-T01-ST02` / [#1228](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1228))
- **Depends on:** `UAD-E07-WP13-T01` ([#518](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/518)) — [consent-management contract](../planning/tenant-device/consent-management.md)
- **Architectural baseline:** [Three collections](../architecture/three-collections.md), [ADR 0002](../adrs/0002-passive-source-contract.md), [Security architecture](architecture.md), [Authorization](authorization.md), [Tenant isolation](tenant-isolation.md), [Threat model](threat-model.md)
- **Fixture:** [`tests/fixtures/security/consent.json`](../../tests/fixtures/security/consent.json) (synthetic only, zero secrets or real serials)
- **Contract implementation & tests:** [`e16_wp07_bind_collection_and_execution_to_explicit_consen.py`](e16_wp07_bind_collection_and_execution_to_explicit_consen.py), [`test_e16_wp07_bind_collection_and_execution_to_explicit_consen.py`](test_e16_wp07_bind_collection_and_execution_to_explicit_consen.py)

## 1. Architectural invariants

1. **Strict separation of passive discovery and workload execution.** Passive BOINC (`get_host_info`, `get_state`, `get_cc_status`, `get_disk_usage`) and Folding@home (`info`, `status_snapshot`) discovery adapters perform read-only inspection only. Discovery starts zero workloads and never invokes the compute execution boundary—even when `compute_participation` consent is active.
2. **Discovery opt-in never implies workload execution.** A `passive_discovery` grant authorizes read-only inventory collection only (`no_inventory_grant_authorizes_work_execution`). Compute participation requires a separate, explicit `compute_participation` opt-in grant with complete, valid resource bounds.
3. **Independently versioned consent in `user_data`.** Consent records, append-only consent events, dispatch decision records, and stop directives are stored exclusively in the `user_data` schema (never in `hardware_catalog` or `software_catalog`) with tenant Row-Level Security (RLS). `passive_discovery` and `compute_participation` carry independent monotonic `consent_version` counters per `(tenant_id, device_id, capability)`.
4. **Source lineage and explicit unknowns preserved.** Passive discovery observations retain `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, and `schema_version` inside `user_data`, keeping `catalog_id: null`, `match_confidence: null`, and unverified fields explicit.
5. **Fail-closed on every missing, revoked, stale, or resource-incomplete condition.** Any absent, unconfirmed (`pending`), revoked, expired, superseded-policy-notice, or resource-incomplete/out-of-bounds permission denies execution before the execution boundary is ever called.
6. **Tenant isolation keyed on `(tenant_id, device_id)`.** Two tenants sharing an identical `device_name` (e.g., `synthetic-workstation-01`) remain completely isolated; foreign-tenant grants never become candidates and never appear in decision evidence.

## 2. Capability matrix

<!-- BEGIN capability-matrix -->
| Capability | Sources | Categories | Authorizes work execution | Requires explicit opt-in | Requires resource limits | Default state |
| --- | --- | --- | --- | --- | --- | --- |
| `passive_discovery` | `boinc`, `foldingathome` | `hardware`, `software` | `false` | `false` | `false` | `off` |
| `compute_participation` | `boinc`, `foldingathome` | `compute` | `true` | `true` | `true` | `off` |
<!-- END capability-matrix -->

## 3. Consent record fields and state transitions (`UAD-E16-WP07-T01-ST01`)

### Record semantics in `user_data`

Every consent record in `user_data` records:

- **Scope:** `tenant_id` (UUID), `device_id` (UUID; required for `compute_participation`, optional tenant-wide for `passive_discovery`), `device_name` (informational only, never used for authorization matching), `capability`, and `source_families` (`boinc`, `foldingathome`).
- **Versioning:** `schema_version` (`1.0.0`), `policy_version` (notice identifier such as `notice-2026-06`), and an independent per-capability `consent_version` integer.
- **Actor & timestamps:** `actor` (verified subject/admin), `effective_at` (inclusive UTC start), `expires_at` (exclusive UTC expiry or `null`), `revoked_at` (exclusive UTC revocation instant or `null`), and `revoked_by`.
- **Effective state & boundary rule:** Temporal validity is half-open: `effective_at <= at < revoked_at` and `at < expires_at`. At `at == revoked_at`, revocation wins and execution is denied (`revoked_consent`).
- **Persistence across restart:** All records, append-only `ConsentEvent` entries, `DispatchDecisionRecord` entries, and `StopDirective` records persist in `user_data` and reload unchanged across service restarts (revoked remains `revoked`; pending remains `pending`; independent `consent_version` counters are preserved).

### State transition table

<!-- BEGIN state-transitions -->
| From state | Event | To state | Execution allowed |
| --- | --- | --- | --- |
| `off` | `request_opt_in` | `pending` | `false` |
| `pending` | `confirm_opt_in` | `active` | `true` |
| `active` | `revoke_consent` | `revoked` | `false` |
| `pending` | `revoke_consent` | `revoked` | `false` |
| `active` | `ttl_elapsed` | `expired` | `false` |
| `active` | `policy_version_superseded` | `stale` | `false` |
<!-- END state-transitions -->

Revocation is terminal for a given `consent_id` and retains the historical record in `user_data` (no delete path exists). Re-enabling a capability after revocation requires a new opt-in cycle with an incremented `consent_version`.

## 4. Mandatory resource bounds for workload execution

`compute_participation` requires a complete, valid `resource_limits` object; omitting or setting any field to `null` or an out-of-bounds value fails closed (`resource_limits_incomplete` or `invalid_resource_limits`):

| Field | Required type | Safety bounds | Denial reason if violated |
| --- | --- | --- | --- |
| `max_cpu_percent` | number | `0 < value <= 100` | `resource_limits_incomplete` / `invalid_resource_limits` |
| `max_gpu_percent` | number | `0 <= value <= 100` | `resource_limits_incomplete` / `invalid_resource_limits` |
| `max_memory_mb` | integer | `value > 0` | `resource_limits_incomplete` / `invalid_resource_limits` |
| `max_concurrent_tasks` | integer | `value >= 1` | `resource_limits_incomplete` / `invalid_resource_limits` |
| `allow_on_battery` | boolean | explicit `true` or `false` | `resource_limits_incomplete` / `invalid_resource_limits` |
| `max_duration_seconds` | integer | `value > 0` | `resource_limits_incomplete` / `invalid_resource_limits` |

Any queued workload whose `requested_resources` exceed the consented ceiling (for example `cpu_percent > max_cpu_percent` or `on_battery: true` when `allow_on_battery: false`) is denied (`resource_limit_exceeded`) with zero calls to the execution boundary.

## 5. Dispatch-time consent check and stop process (`UAD-E16-WP07-T01-ST02`)

```mermaid
flowchart LR
  Q["Queued WorkloadTask"] --> CHECK{"Re-check current consent in user_data at dispatch instant"}
  CHECK -- "active + policy match + limits valid" --> EXEC["Invoke Execution Boundary (call_count += 1)"]
  CHECK -- "missing / pending / revoked / stale / incomplete" --> DENY["Record DispatchDecisionRecord (dispatched=false); call_count unchanged"]
  REV["Revocation Event in user_data"] --> CANCEL["Cancel pending queued items before dispatch"]
  REV --> STOP["Emit StopDirective (graceful_drain_then_abort, deadline=30s, fallback=force_terminate_on_timeout) for accepted work"]
```

1. **Pre-dispatch verification:** Enqueueing a workload task never calls the execution boundary. Immediately before a queued item is admitted, the dispatcher evaluates current `compute_participation` consent in `user_data` at the dispatch timestamp and records an immutable `DispatchDecisionRecord`.
2. **Revoked pending items:** If consent is revoked after a task is queued and before dispatch, admission denies with `revoked_consent`, records `dispatched: false` in `user_data`, and never invokes the execution function (`call_count == 0`).
3. **Policy-defined stop process for accepted work:** When revocation (or expiry/staleness) hits already-accepted work for `(tenant_id, device_id)`:
   - Pending tasks in the queue are cancelled immediately with `DispatchDecisionRecord(decision="denied", reason="revoked_consent", dispatched=false)`.
   - Accepted tasks receive a `StopDirective` (`action: "graceful_drain_then_abort"`, `stop_deadline_seconds: 30`, `fallback_action: "force_terminate_on_timeout"`, `forbid_new_checkpoint_or_work_fetch: true`), are transitioned to `stopped`, and remain recorded in `user_data`.
   - Active `passive_discovery` consent is unaffected by `compute_participation` revocation, and all `user_data` audit history is retained.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
