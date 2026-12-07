# Independent Startup, Liveness, and Readiness Probe Contract (`UAD-E17-WP16-T01`)

- **Work item:** [UAD-E17-WP16-T01 (#1293)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1293) · parent [UAD-E17-WP16 (#1272)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1272)
- **Evaluator & HTTP probe runtime:** [`ops/health/e17_wp16_define_independent_startup_liven.py`](./e17_wp16_define_independent_startup_liven.py)
- **Synthetic contract fixtures:** [`ops/health/e17-wp16-probe-contract-fixtures.json`](./e17-wp16-probe-contract-fixtures.json)
- **Contract test suite:** [`tests/contracts/test_e17_wp16_define_independent_startup_liven.py`](../../tests/contracts/test_e17_wp16_define_independent_startup_liven.py)

> [!IMPORTANT]
> All probe payloads, socket checks, and verification fixtures defined here are **synthetic only** (`synthetic_only: true`, `operational_approval_granted: false`). Probe responses expose **only closed-set status and error categories** and never emit stack traces, SQL text, table names, hostnames, IP addresses, DSNs, credentials, or unit/tenant identifiers.

## 1. Probe Separation and Independence Rules

UAD services expose three strictly independent lifecycle probes plus a separate non-gating optional-source status endpoint:

| Probe | Endpoint | Purpose | Evaluates Process | Evaluates DB & 3 Schemas | Evaluates Optional Adapters | DB Outage Impact |
| --- | --- | --- | --- | --- | --- | --- |
| `startup` | `GET /startupz` | Verifies one-time bootstrap & passive mode latch | Yes | No (post-latch) | No | Remains `200 started` once bootstrapped |
| `liveness` | `GET /healthz` | Verifies process/event-loop responsiveness only | Yes | **Never** | **Never** | Remains `200 ok` (0 mass restarts) |
| `readiness` | `GET /readyz` | Gates traffic on DB reachability & 3-collection schema contract | Yes (via startup latch) | **Yes (fail-closed)** | Non-gating category only | Drops to `503 not_ready` (`database_unavailable` / `database_timeout`) |
| `optional_sources` | `GET /health/optional-sources` | Surfaces optional passive source adapter state separately | No | No | Yes (read-only) | Stays independent (`200`) |

### Core Isolation Guarantees

1. **Liveness checks the process only (`/healthz`):** Liveness checks only whether the process is alive, has not panicked, and its event loop responds within the liveness deadline (`1000 ms`). It **never** opens database connections, inspects migration state, or checks optional source adapters (BOINC, Folding@home, osquery, Fleet).
2. **Database outages remove readiness without mass restarts:** When PostgreSQL goes down or hangs past `db_check_deadline_ms` (`1500 ms`), `/readyz` fails closed (`503 not_ready` with `database_unavailable` or `database_timeout`) so orchestrators remove instances from load-balancer rotation, while `/healthz` stays `200 ok` across every replica—preventing crash-loop mass restarts during database recovery.
3. **Readiness verifies required schema and connectivity:** `/readyz` requires startup completion, non-draining state, reachable PostgreSQL within deadline, presence of all three independent schemas (`user_data`, `hardware_catalog`, `software_catalog`), compatible schema revision with zero pending migrations, valid migration ledger checksum, and intact unit-data isolation.
4. **Degraded optional source access stays separate:** Missing, disabled, or unreachable optional passive adapters (e.g., `boinc_passive`, `fah_passive`, `osquery_passive`) never fail `/healthz` or `/readyz`. `/readyz` continues returning `200 ready` (`error_category: "none"`) while reporting the non-gating `optional_sources` category (`degraded_missing_adapter`, `degraded_unavailable`, or `disabled`), and `GET /health/optional-sources` reports optional source state separately.

## 2. Closed-Set Response Contract

Every probe response body is strictly bounded to closed-set category strings (`Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`):

- **`GET /startupz`** keys: `probe`, `status`, `error_category`
  - `status`: `started` (`200`), `starting` (`503`), `disabled` (`503`), `failed` (`503`)
  - `error_category`: `none`, `startup_in_progress`, `startup_config_invalid`, `probe_disabled`
- **`GET /healthz`** keys: `probe`, `status`, `error_category`
  - `status`: `ok` (`200`), `unhealthy` (`503`)
  - `error_category`: `none`, `process_unresponsive`, `process_panicked`, `probe_disabled`
- **`GET /readyz`** keys: `probe`, `status`, `error_category`, `optional_sources`
  - `status`: `ready` (`200`), `not_ready` (`503`)
  - `error_category`: `none`, `startup_in_progress`, `startup_config_invalid`, `instance_draining`, `database_unavailable`, `database_timeout`, `missing_required_schema`, `schema_incompatible`, `pending_migrations`, `ledger_checksum_mismatch`, `schema_isolation_violation`, `probe_disabled`
  - `optional_sources` (non-gating): `healthy`, `degraded_missing_adapter`, `degraded_unavailable`, `disabled`, `not_evaluated`
- **`GET /health/optional-sources`** keys: `probe`, `status`, `error_category`
  - `status`: `healthy` (`200`), `degraded` (`200`), `disabled` (`200`)
  - `error_category`: `none`, `optional_adapter_missing`, `optional_source_unavailable`, `optional_sources_disabled`

Unsupported routes (`404`) and unsupported HTTP methods (`405`) return only closed-set categories (`probe: "unknown"`, `status: "not_found" | "method_not_allowed"`, `error_category: "unsupported_route" | "method_not_allowed"`).

### Forbidden Response Internals

Probe responses are validated fail-closed to ensure they never contain:
- Stack traces, Python/OS versions, file paths, or raw exception strings
- SQL queries, migration filenames, schema/table names, or column names
- Hostnames, IPv4/IPv6 addresses, port numbers, socket paths, or DSNs
- Credentials, bearer tokens, JWTs, private keys, or cryptographic digests
- Unit-specific identifiers (`tenant_id`, `device_id`, `device_uuid`, `serial_number`, `observation_id`)

## 3. Probe Deadlines and Orchestrator Timing

| Probe | Probe Timeout (`ms`) | Internal Check Deadline (`ms`) | Period (`s`) | Failure Threshold | Success Threshold |
| --- | --- | --- | --- | --- | --- |
| `startup` (`/startupz`) | `2000` | `1500` | `5` | `12` | `1` |
| `liveness` (`/healthz`) | `1000` | `500` | `10` | `3` | `1` |
| `readiness` (`/readyz`) | `2000` | `1500` (DB check) | `5` | `3` | `1` |
| `optional_sources` (`/health/optional-sources`) | `1000` | `500` | `15` | `3` | `1` |

A stalled database socket or slow schema query is bounded by `db_check_deadline_ms` (`1500 ms`), returning `503 not_ready` with `error_category: "database_timeout"` inside the `2000 ms` probe deadline instead of blocking worker threads or leaking socket details.

## 4. Architectural Constraints

1. **Three independent PostgreSQL collections:** Readiness checks require `user_data`, `hardware_catalog`, and `software_catalog` to be present and isolated (`missing_required_schema` / `schema_isolation_violation` on violation) while keeping unit-specific records confined to `user_data`.
2. **Lineage preservation and explicit unknowns:** Unknown or missing schema revisions (`null` or unverified migration state) fail readiness closed (`schema_incompatible`) rather than guessing compatibility.
3. **Passive discovery and separate compute opt-in:** Probe configuration enforces `passive_discovery_only: true` and `compute_opt_in_required: true`. Optional source adapters remain strictly passive/read-only and never enable BOINC/Folding@home compute execution.

## 5. Scenario Coverage Matrix

<!-- BEGIN e17-wp16-probe-matrix -->
| Case ID | Class | `/startupz` | `/healthz` | `/readyz` | `/readyz` `error_category` | `/readyz` `optional_sources` |
| --- | --- | --- | --- | --- | --- | --- |
| `healthy_all_green` | `positive` | `200 started` | `200 ok` | `200 ready` | `none` | `healthy` |
| `startup_warming_in_progress` | `boundary` | `503 starting` | `200 ok` | `503 not_ready` | `startup_in_progress` | `not_evaluated` |
| `startup_config_failed` | `negative_control` | `503 failed` | `200 ok` | `503 not_ready` | `startup_config_invalid` | `not_evaluated` |
| `bad_schema_missing_software_catalog` | `negative_control` | `200 started` | `200 ok` | `503 not_ready` | `missing_required_schema` | `not_evaluated` |
| `bad_schema_missing_user_data` | `negative_control` | `200 started` | `200 ok` | `503 not_ready` | `missing_required_schema` | `not_evaluated` |
| `bad_schema_incompatible_revision` | `negative_control` | `200 started` | `200 ok` | `503 not_ready` | `schema_incompatible` | `not_evaluated` |
| `bad_schema_pending_migrations` | `negative_control` | `200 started` | `200 ok` | `503 not_ready` | `pending_migrations` | `not_evaluated` |
| `bad_schema_ledger_checksum_mismatch` | `negative_control` | `200 started` | `200 ok` | `503 not_ready` | `ledger_checksum_mismatch` | `not_evaluated` |
| `bad_schema_isolation_violation` | `negative_control` | `200 started` | `200 ok` | `503 not_ready` | `schema_isolation_violation` | `not_evaluated` |
| `database_down_unreachable` | `negative_control` | `200 started` | `200 ok` | `503 not_ready` | `database_unavailable` | `not_evaluated` |
| `database_down_timeout_deadline` | `negative_control` | `200 started` | `200 ok` | `503 not_ready` | `database_timeout` | `not_evaluated` |
| `instance_draining_active` | `boundary` | `200 started` | `200 ok` | `503 not_ready` | `instance_draining` | `not_evaluated` |
| `optional_adapter_missing_ready` | `positive` | `200 started` | `200 ok` | `200 ready` | `none` | `degraded_missing_adapter` |
| `optional_adapter_unavailable_ready` | `positive` | `200 started` | `200 ok` | `200 ready` | `none` | `degraded_unavailable` |
| `optional_adapter_disabled_ready` | `positive` | `200 started` | `200 ok` | `200 ready` | `none` | `disabled` |
| `liveness_process_unresponsive` | `negative_control` | `200 started` | `503 unhealthy` | `200 ready` | `none` | `healthy` |
<!-- END e17-wp16-probe-matrix -->

## 6. Offline Verification

```text
python3 -B ops/health/e17_wp16_define_independent_startup_liven.py
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp16_define_independent_startup_liven.py
python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
