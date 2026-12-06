# Usage Telemetry (`UAD-E07-WP12-T01`)

- **Issue:** [#517](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/517)
- **Contract:** `schemas/user-data/usage-telemetry/`
- **Fixture:** `tests/fixtures/uad/tenant-device/usage-telemetry.json` (synthetic only, zero secrets)
- **Depends on:** [device observations](device-observations.md) (#514), [consent management](consent-management.md) (#518)

## 1. Purpose

A separate, minimized event schema for privacy-safe operational signals only. Each category has a documented unit, a fixed time bucket, and one allowed purpose. Collection defaults OFF; only opted-in scoped categories ingest; revocation stops collection immediately. No foreground titles, commands, keystrokes, or content ever pass validation.

## 2. Category allowlist

<!-- BEGIN categories -->
| Category | Unit | Time bucket | Allowed purpose |
| --- | --- | --- | --- |
| cpu.percent | percent | 300 s | capacity_planning |
| memory.used_bytes | bytes | 300 s | capacity_planning |
| network.rx_bytes | bytes | 300 s | capacity_planning |
| network.tx_bytes | bytes | 300 s | capacity_planning |
| disk.io_bytes | bytes | 300 s | capacity_planning |
| power.watts | watts | 300 s | capacity_planning |
| compute.duration_seconds | seconds | 3600 s | resource_audit |
<!-- END categories -->

## 3. Validation and dispositions

<!-- BEGIN dispositions -->
| Disposition | Meaning |
| --- | --- |
| accepted | valid, consented, within skew and retention |
| consent_absent | no consent record (collection defaults off) |
| consent_revoked | revoked consent stops collection |
| denied_sensitive_field | title/command/keystroke/content/serial-like key present |
| category_not_allowlisted | unknown category |
| value_not_numeric / negative_value | bad or negative value |
| unit_mismatch / purpose_mismatch | unit or purpose differs from the documented spec |
| skew_exceeded | collected_at too far from the time bucket |
| retention_expired | event older than the retention window |
<!-- END dispositions -->

## 4. Retention and aggregation

Events are kept for `retention_days` (default 30); expired events are refused at ingest and purged on `purge_expired`. Aggregation is per tenant, per device, per time bucket; an empty aggregate returns zero totals per category and never fails.

## 5. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q schemas/user-data/usage-telemetry/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
