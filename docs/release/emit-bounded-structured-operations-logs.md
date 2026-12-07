# Bounded Structured Operations Logs (`UAD-E17-WP13-T01`)

- **Issue:** [#1290](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1290) (`UAD-E17-WP13-T01`, Parent: `UAD-E17-WP13` / [#1269](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1269); Subtask: `UAD-E17-WP13-T01-ST01` / [#1313](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1313))
- **Deliverable schema:** [`ops/observability/log-schema.json`](../../ops/observability/log-schema.json)
- **Emitter & validator:** [`ops/observability/e17_wp13_emit_bounded_structured_operations_logs.py`](../../ops/observability/e17_wp13_emit_bounded_structured_operations_logs.py)
- **Synthetic fixtures:** [`tests/fixtures/observability/e17-wp13-operations-logs.json`](../../tests/fixtures/observability/e17-wp13-operations-logs.json)
- **Contract tests:** [`tests/contracts/test_e17_wp13_emit_bounded_structured_operations_logs.py`](../../tests/contracts/test_e17_wp13_emit_bounded_structured_operations_logs.py)
- **ST01 contract tests (`#1313`):** [`tests/contracts/test_e17_wp13_st01_separate_diagnostics_from_restricted_l.py`](../../tests/contracts/test_e17_wp13_st01_separate_diagnostics_from_restricted_l.py)

## 1. Architectural Invariants

1. **Three-collection isolation:** PostgreSQL keeps `user_data`, `hardware_catalog`, and `software_catalog` separate. Unit-specific records, source payload lineage, and unverified observation fields stay inside `user_data`.
2. **Restricted lineage separation via `audit_ref` (`UAD-E17-WP13-T01-ST01`):** Instead of writing device-specific facts or `raw_value` bodies to shared operations logs, emitters store restricted lineage inside `user_data` and emit only an opaque `auditref://user_data/<record_class>/<hex>` token (`bounded_context.collection_boundary = "user_data_ref_only"`).
3. **Passive discovery vs. compute opt-in:** Shared operations logs record `passive_discovery_only: true` and block unauthorized compute execution attempts (`COMPUTE_OPT_IN_REQUIRED`) unless explicit compute opt-in exists.
4. **Excluded fields and scrubbed exception paths:** Shared operations logs require `timestamp_utc`, `component`, `severity`, `error_code`, scoped `correlation_id` (`corr:<scope>:<hex>`), `audit_ref`, `outcome`, single-line scrubbed `message` (`<= 256` chars), and `bounded_context` (`byte_size <= 2048`), while rejecting raw payloads, device UUIDs, tenant IDs, secrets, and synthetic forbidden markers—including on exception paths.
5. **Non-crashing sink/logger fallback:** A missing logger (`None`) or a disabled/failing log sink never crashes passive discovery; the logger records a bounded safe fallback entry (`sink_status` = `disabled` / `unavailable` / `fallback_safe`) without emitting raw payloads.

## 2. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp13_emit_bounded_structured_operations_logs.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp13_st01_separate_diagnostics_from_restricted_l.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
python3 -B /tmp/uad-preflight-audit.py <worktree> <base_sha>
```
