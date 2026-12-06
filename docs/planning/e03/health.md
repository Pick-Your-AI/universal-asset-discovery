# E03-WP15: Agent Health Reporting

Contract `1.0.0` for `UAD-E03-WP15-T01` ([#342](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/342)). Depends on the agent lifecycle contract (`UAD-E03-WP03-T01`, [#296](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/296)), whose states it reports. Emits minimized local health states — collector running, last success, backlog and error taxonomy — with no user or source payload fields.

> **Path note:** the deliverable path `packages/agent-runtime/agent-health-reporting/` holds a pointer README only — hyphenated directories under `packages/` must not contain Python modules. The real stdlib package is `packages/uad_agent_health_reporting/` (`agent_health_reporting.py`, `tests/`, `README.md`).

## 1. Input

`build_health_report(raw, config)`:
- `raw`: a local status snapshot — `now` (ISO 8601 with offset), `agent_version` (`MAJOR.MINOR.PATCH`) and `collectors`, each with `collector_id`, `lifecycle_state` (a #296 state), `last_success_at`, `last_run_completed_at`, `asset_count`, `backlog`, `oldest_backlog_age_seconds` and `errors` (`{code, message, ...}`). The snapshot may hold anything else; nothing else is read.
- `config`: `registered_collectors`, `stale_after_seconds`, `backlog_high`. Thresholds are configuration; the fixture values are test values.

## 2. Redacted status export

The report holds only these fields; `export_status` writes canonical JSON and refuses a report with any other field.

| Level | Fields |
| --- | --- |
| Report | `contract_version`, `agent_version`, `generated_at` (UTC), `mode`, `degraded_reasons`, `collectors`, `unregistered_collectors` |
| Collector | `collector_id`, `lifecycle_state`, `running` (`ready` or `draining`), `last_success_at` (UTC), `outcome`, `asset_count`, `backlog`, `oldest_backlog_age_seconds`, `errors` (count per taxonomy code), `degraded_reasons` |

Never exported: error messages and any other free text, host and user names, device ids, serial numbers, addresses, file paths and source payloads. An unregistered collector id (it may carry a host or user name) is dropped and only counted. Device identity is attached by the transport layer, not by this report.

**Error taxonomy:** `permission_denied`, `source_unavailable`, `timeout`, `parse_error`, `transport_failure`, `buffer_full`, `consent_missing`, `internal`; any other code counts as `unclassified`.

## 3. No permission versus no assets

| Outcome | Meaning | `asset_count` |
| --- | --- | --- |
| `assets_found` | the collector ran and found assets | the count |
| `no_assets` | the collector ran with access and found nothing | `0` |
| `no_permission` | the collector was denied access to its source (`permission_denied` error) | `null` — never `0` |
| `not_run` | the collector has not completed a run | `null` |

## 4. Degraded mode meanings

| Mode | Meaning |
| --- | --- |
| `healthy` | at least one registered collector runs and no degraded reason applies |
| `degraded` | at least one collector runs and one or more reasons apply |
| `unavailable` | no registered collector runs |

| Reason | When |
| --- | --- |
| `collector_not_running` | lifecycle state is not `ready` or `draining` |
| `never_succeeded` | no `last_success_at` |
| `stale_success` | last success older than `stale_after_seconds` |
| `backlog_high` | backlog above `backlog_high` |
| `permission_denied` | outcome `no_permission` |
| `transport_failing` | one or more `transport_failure` errors |
| `unregistered_collector` | an unregistered collector was dropped |

Other errors (for example `parse_error`) are counted but do not by themselves degrade the mode.

## 5. Fail closed

A timestamp without an offset, a negative or non-integer count, an unknown lifecycle state, a malformed agent version or a missing `now` raises `HealthReportError`, and no report is produced.

## 6. Fixture cases (`tests/fixtures/planning/e03/agent-health-reporting.json`)

Every case's input is checked against the seeded `sentinels` (host, user, serial, documentation IP, path, device id, payload, error message and collector id); no export contains any of them.

| Case | Asserts |
| --- | --- |
| `ah-01-healthy` | two collectors running, recent success, assets found → `healthy` |
| `ah-02-no-permission-vs-no-assets` | gpu denied → `no_permission`, `asset_count` null; usb empty → `no_assets`, `0`; mode `degraded` (`permission_denied`) |
| `ah-03-sentinel-redaction` | sentinels in host, user, serial, IP, path, device, payload and error message never reach the export; `parse_error` counted |
| `ah-04-stale-and-backlog` | `stale_success`, `backlog_high`, `transport_failing` |
| `ah-05-nothing-running` | suspended and stopped collectors → `unavailable`; never-run collector `not_run` |
| `ah-06-unregistered-collector-and-unknown-code` | unregistered id dropped and counted; unknown code → `unclassified` |
| `ah-07-timezone-normalized` | `+05:30` times reported in UTC |
| `ah-08-invalid-input-fails-closed` | six invalid inputs each raise `HealthReportError` |

## 7. Enforcement

`packages/uad_agent_health_reporting/tests/test_agent_health_reporting.py` runs every case, checks that the sentinels really are in the inputs, that exports hold only allowlisted fields, and that reports are deterministic. Negative controls (copying error messages, reporting denied access as zero assets, keeping unregistered collectors) each make the fixture fail.

All verification is synthetic. These tests do not show policy or legal compliance.
