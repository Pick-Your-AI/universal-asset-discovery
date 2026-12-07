# Query scheduling

Status: versioned contract for `UAD-E09-WP14-T01` ([#661](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/661)) and fixture subtask `UAD-E09-WP14-T01-ST01` ([#683](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/683)). Parent `UAD-E09-WP14` ([#640](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/640)); builds on `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)) and `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)).

This deliverable is **Phase 2**, gated behind the **Phase 1 passive inventory gate** and an explicit scheduled-query opt-in (`ADR 0002`). It enforces per-pack interval, deterministic jitter, timeout, bounded concurrency, strict no-overlap per `(host_id, query_id)`, on-battery rules, missed-tick coalescing, bounded service backoff/retry, explicit cancellation, immediate pause on revoked authorization, and fail-closed oversize output rejection with **zero live-query fallback**. All execution uses a deterministic `FakeClock` against synthetic mock Fleet REST responses (`fleet-v4.62.0`) and recorded osquery evidence (`5.14.1`).

## 1. Scope and upstream pins

| Item | Pin | Primary evidence | License / Notice |
| --- | --- | --- | --- |
| Fleet | `fleet-v4.62.0` | [rest-api.md](https://github.com/fleetdm/fleet/tree/fleet-v4.62.0) | `MIT AND CC-BY-SA-4.0 (docs) AND Fleet-EE` (`selected_route: null`) |
| osquery | `5.14.1` | [packs.cpp](https://github.com/osquery/osquery/blob/5.14.1/osquery/config/packs.cpp), [schema](https://osquery.io/schema/) | `Apache-2.0 OR GPL-2.0-only` (`selected_route: null`) |
| Implementation | `collectors/osquery/query-scheduling/e09_wp14_query_scheduling.py` | This deliverable (`#661`) | `MIT` (original UAD code) |
| Fixture | `tests/fixtures/uad/fleet-osquery/query-scheduling.json` | This deliverable (`#683`) | Synthetic only |
| Tests | `collectors/osquery/query-scheduling/test_e09_wp14_query_scheduling.py` | This deliverable (`#661`) | Offline stdlib pytest suite |

No upstream source from `osquery` or `Fleet` is vendored (`vendored_upstream_source: false`), and notice separation is recorded in `collectors/osquery/query-scheduling/NOTICE.md`.

## 2. Capability bounds and safety invariants

Generated from `e09_wp14_query_scheduling.render_capability_table()`:

<!-- BEGIN CAPABILITY TABLE -->
| capability | bound / value |
|---|---|
| `phase` | `2` |
| `requires_phase1_gate` | `true` |
| `requires_scheduled_opt_in` | `true` |
| `allow_live_query_fallback` | `false` |
| `allow_overlap_per_host_query` | `false` |
| `oversize_is_explicit_failure` | `true` |
| `collection_target` | `user_data` |
| `osquery_pin` | `5.14.1` |
| `fleet_pin` | `fleet-v4.62.0` |
| `interval_seconds` | `300..86400` |
| `snapshot_min_interval_seconds` | `600` |
| `max_jitter_seconds` | `0..min(300, interval//4)` |
| `timeout_seconds` | `1..600` |
| `max_concurrent_per_pack` | `1..10` |
| `max_dispatch_budget` | `1..100` |
| `max_retries` | `0..3` |
| `max_backoff_seconds` | `1..300` |
| `max_rows` | `1..1000` |
| `max_output_bytes` | `1..65536` |
| `supported_oses` | `linux, macos, windows` |
| `unsupported_oses` | `android, ios, ipados` |
| `on_battery_policies` | `allow, defer, throttle` |
<!-- END CAPABILITY TABLE -->

Safety and scheduling invariants:

1. **Phase 1 gate & version/edition/OS/permission checks.** Missing `phase1_gate.passed` or `opt_in_scheduled_queries` fails closed (`rejected_phase1_gate`). Runtime versions outside `5.14.1` / `fleet-v4.62.0` and unverified OSes (`freebsd`) fail as `not_yet_verified`; mobile OSes (`android`, `ios`, `ipados`) and unsupported table/OS combinations fail as `unsupported_for_os`; team-scoped schedules on Fleet Free fail as `rejected_edition_gated`; non-observer Fleet roles or unprivileged access to privileged tables fail as `rejected_permission`.
2. **SQL policy gate.** Every pack query is validated through `#651` `osquery_policy.evaluate_query` (loaded via `importlib` under a unique module name). Only bounded `SELECT` statements on allowlisted tables/columns are accepted (`rejected_query_shape`, `rejected_restricted_column`).
3. **No live query as silent fallback.** Setting `allow_live_query_fallback: true`, targeting non-`GET` or `/api/v1/fleet/queries/*/run` endpoints, or emitting an `attempt_live_query_fallback` event fails closed immediately as `prohibited_live_query_fallback` (`live_query_fallback_attempted: false`).
4. **Immediate pause on revoked authorization.** Revoked initial authorization (`authorization.initial == "revoked"`) or a mid-run `revoke_authorization` / `authorization.revoke_at` event immediately pauses the schedule, cancels any active in-flight dispatches, clears pending retries, and blocks all subsequent dispatches (`paused_revoked_authorization`, `paused: true`).
5. **No overlap per `(host_id, query_id)`.** `allow_overlap` must be `false`. Any tick arriving while `(host_id, query_id)` already has an active `in_flight` run is skipped (`overlap_prevented_count += 1`) and rescheduled to the next interval.
6. **Deterministic jitter, concurrency queue, and dispatch budget.** Initial and subsequent ticks add SHA-256 deterministic jitter in `[0, jitter_seconds]` per `(host_id, pack_id, query_id, tick_index)`. Bursts exceeding `max_concurrent` queue deterministically in FIFO order; total initiated dispatches never exceed `max_dispatches`.
7. **Missed-tick coalescing.** When `stall_windows` advance the `FakeClock` past one or more missed scheduled ticks `[stall_from, stall_to)`, all missed ticks per slot are counted in `missed_ticks_coalesced` and collapsed into **at most one** catch-up dispatch at `stall_to`.
8. **On-battery and offline host rules.** Offline hosts skip due ticks (`offline_host`), cancel pending retries, and never fall back to live queries. On-battery hosts either `defer` ticks until AC returns or `throttle` effective interval by `battery_interval_multiplier >= 2`.
9. **Bounded timeout & service backoff.** Active runs exceeding `timeout_seconds` fail as timed out (`timed_out_count`), release their slot, and retry up to `max_retries` using exponential backoff `min(max_backoff_seconds, base_backoff_seconds * 2**attempt)`. HTTP `429`/`5xx` responses honor `retry_after` when `<= max_backoff_seconds`; exhausting retries fails closed as `retryable_backoff_exhausted`. HTTP `401`/`402`/`403` never retry.
10. **Oversize output is explicit failure.** Exceeding `max_output_bytes`, exceeding `max_rows`, or receiving `truncated: true` fails closed as `rejected_oversize_output` with `rows_emitted: 0` and zero observations emitted — never silently truncated success.

## 3. Exact input contract (`query-scheduling.json`)

`e09_wp14_query_scheduling.validate_fixture` enforces this contract fail-closed (`QuerySchedulingError` on unknown fields, wrong pins, capability drift, non-synthetic data, duplicate case IDs, or missing required coverage tags):

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `licenses` | object | `osquery` and `fleet` entries with `selected_route: null` and `vendored_upstream_source: false` |
| `capabilities` | object | must equal `e09_wp14_query_scheduling.capabilities()` verbatim |
| `cases` | array | non-empty unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].surface` | string | `osquery-recorded` or `fleet-mock-rest` |
| `cases[].phase1_gate` | object | `{"passed": bool, "opt_in_scheduled_queries": bool}` |
| `cases[].authorization` | object | `{"initial": "authorized"\|"revoked", "revoke_at": int\|null}` |
| `cases[].start_time` | string | timezone-aware ISO-8601 UTC timestamp |
| `cases[].window_seconds` | integer | simulation horizon `0..86400` |
| `cases[].runtime` | object | `{"os", "osquery_version", "fleet_version", "fleet_edition", "declared_permission"}` |
| `cases[].pack` | object | pack scheduling policy bounds (`interval_seconds`, `snapshot`, `jitter_seconds`, `timeout_seconds`, `max_concurrent`, `allow_overlap`, `max_dispatches`, `max_retries`, `base_backoff_seconds`, `max_backoff_seconds`, `on_battery_policy`, `battery_interval_multiplier`, `max_output_bytes`, `max_rows`, `allow_live_query_fallback`, `queries`) |
| `cases[].hosts` | array | 1..20 unique hosts `{host_id, initial_online, initial_on_battery}` |
| `cases[].timeline` | array | chronological events `{at, action, ...}` (`set_host_state`, `revoke_authorization`, `cancel_pack`, `cancel_run`, `attempt_live_query_fallback`) |
| `cases[].stall_windows` | array | ordered disjoint fake-clock stall intervals `{"from": int, "to": int}` |
| `cases[].responses` | object | synthetic mock REST / recorded osquery outcome script (`default`, `by_attempt`, `by_host`) |
| `cases[].expected` | object | exact expected counters, `disposition`, `paused`, `live_query_fallback_attempted`, and `rows_emitted` |
| `cases[].tags` | array | controlled coverage tags (`allowed`, `burst`, `no-overlap`, `missed-tick`, `service-backoff`, `backoff-exhausted`, `timeout`, `cancellation`, `revoked-auth`, `offline-host`, `on-battery`, `oversize-output`, `no-live-fallback`, `phase1-gate`, `edition-gate`, `os-gate`, `version-gate`, `permission-denied`, `invalid-schedule`, etc.) |

## 4. Expected output shape and `user_data` envelope

`simulate(case)` returns a `ScheduleSimulationResult`:
- `case_id`, `surface`, `pack_id`, `disposition`, `detail`
- Counters: `permitted_dispatches`, `completed_dispatches`, `failed_dispatches`, `retry_count`, `timed_out_count`, `cancelled_count`, `overlap_prevented_count`, `missed_ticks_coalesced`, `peak_concurrency`, `rows_emitted`
- Safety flags: `paused`, `live_query_fallback_attempted` (always `False`), `live_query_fallback_blocked_count`, `blocked_by_reason`
- `dispatches`: tuple of `DispatchRecord` items emitted only when `disposition == "accepted"`

`build_observations(result, ...)` wraps each `DispatchRecord` in `schemas/observations/v1.json` targeting PostgreSQL `user_data` (`catalog_id: null`, `match_confidence: null`, `source_record_id: "<surface>:schedule:<pack_id>:<query_id>:<dispatch_id>"`). Passing any non-emitting disposition (`accepted_idle`, `paused_revoked_authorization`, `cancelled`, `rejected_oversize_output`, `prohibited_live_query_fallback`, etc.) raises `QuerySchedulingError` fail-closed.

## 5. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/query-scheduling.json` via `render_case_table`:

<!-- BEGIN CASE TABLE -->
| case | surface | disposition | permitted | completed | retries | timeouts | cancelled | overlaps | missed | rows |
|---|---|---|---|---|---|---|---|---|---|---|
| `healthy-multi-host-jitter` | `osquery-recorded` | `accepted` | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| `healthy-fleet-mock-rest-premium-team` | `fleet-mock-rest` | `accepted` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| `fake-clock-burst-concurrency-and-budget` | `osquery-recorded` | `accepted` | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 4 |
| `no-overlap-per-host-query` | `osquery-recorded` | `accepted` | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 1 |
| `missed-tick-coalescing` | `osquery-recorded` | `accepted` | 3 | 3 | 0 | 0 | 0 | 0 | 3 | 3 |
| `service-backoff-retry-recovered` | `fleet-mock-rest` | `accepted` | 3 | 1 | 2 | 0 | 0 | 0 | 0 | 1 |
| `service-backoff-exhausted` | `fleet-mock-rest` | `retryable_backoff_exhausted` | 3 | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| `dispatch-timeout-exhausted` | `osquery-recorded` | `retryable_backoff_exhausted` | 2 | 0 | 1 | 2 | 0 | 0 | 0 | 0 |
| `explicit-pack-cancellation` | `osquery-recorded` | `cancelled` | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| `immediate-pause-revoked-auth-initial` | `osquery-recorded` | `paused_revoked_authorization` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `immediate-pause-revoked-auth-mid-run` | `osquery-recorded` | `paused_revoked_authorization` | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| `offline-host-idle-no-fallback` | `osquery-recorded` | `accepted_idle` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `offline-host-recovers-online` | `osquery-recorded` | `accepted` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| `on-battery-deferred-then-ac` | `osquery-recorded` | `accepted` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| `on-battery-throttled-interval` | `osquery-recorded` | `accepted` | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| `oversize-output-bytes-explicit-failure` | `osquery-recorded` | `rejected_oversize_output` | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `oversize-row-count-explicit-failure` | `osquery-recorded` | `rejected_oversize_output` | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `prohibited-live-query-fallback-flag` | `osquery-recorded` | `prohibited_live_query_fallback` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `prohibited-live-query-fallback-endpoint` | `fleet-mock-rest` | `prohibited_live_query_fallback` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `prohibited-live-query-fallback-mid-run` | `osquery-recorded` | `prohibited_live_query_fallback` | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| `phase1-gate-not-passed` | `osquery-recorded` | `rejected_phase1_gate` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `edition-gated-team-schedule-free` | `fleet-mock-rest` | `rejected_edition_gated` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `os-unsupported-mobile-ios` | `osquery-recorded` | `unsupported_for_os` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `os-table-mismatch-apps-linux` | `osquery-recorded` | `unsupported_for_os` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `version-gated-osquery-unverified` | `osquery-recorded` | `not_yet_verified` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `permission-denied-403-no-retry` | `fleet-mock-rest` | `rejected_permission` | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `auth-rejected-401-no-retry` | `fleet-mock-rest` | `rejected_auth` | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `invalid-schedule-overlap-enabled` | `osquery-recorded` | `rejected_invalid_schedule` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `invalid-schedule-snapshot-too-frequent` | `osquery-recorded` | `rejected_invalid_schedule` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `disallowed-sql-restricted-serial` | `osquery-recorded` | `rejected_restricted_column` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `malformed-recorded-payload` | `osquery-recorded` | `rejected_unexpected_result` | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
<!-- END CASE TABLE -->

## 6. Fixture digest and verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: 31f24c61f1ea6feee1c43d14e87abef79438276fd73cf6d9229d32545eb2b065
<!-- END FIXTURE DIGEST -->

Offline verification:

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/osquery/query-scheduling/
```

## 7. References

- osquery 5.14.1: `osquery/config/packs.cpp`
- Fleet `fleet-v4.62.0`: https://fleetdm.com/docs/api/rest-api
- #651 integration: `docs/planning/fleet-osquery/osquery-integration.md`
- #652 pack architecture: `docs/planning/fleet-osquery/query-pack-architecture.md`
- Repository constraints: `docs/architecture/three-collections.md`, `docs/adrs/0002-passive-source-contract.md`
