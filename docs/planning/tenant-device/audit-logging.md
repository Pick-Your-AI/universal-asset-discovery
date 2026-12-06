# User Data Audit Logging (`UAD-E07-WP20-T01`)

Status: Versioned contract `1.0.0` — implementation in [`schemas/user-data/audit-logging/`](../../../schemas/user-data/audit-logging/).

## 1. Purpose

Record actor, tenant, action, reason, target reference, event time and
correlation for sensitive actions, with an append-only, tamper-evident digest
chain. Secret/credential/raw-PII detail is never persisted.

## 2. Audit record

`AuditLog.append(...)` produces an [`AuditEvent`](../../../schemas/user-data/audit-logging/user_data_audit_logging.py):

| Field | Meaning |
| --- | --- |
| `event_id` | Sequential id |
| `tenant_id` | Tenant scope |
| `actor` | Acting principal |
| `action` | `access` / `export` / `correction` / `deletion` / `association` |
| `reason` / `target_reference` / `event_time` | Justification, target, time |
| `correlation_id` | Searchable correlation key |
| `prev_digest` / `digest` | Immutable chain links |

## 3. Tamper evidence and append-only

Each digest is `sha256(prev_digest ␟ canonical(event))`; `verify()` recomputes
the chain, so any later edit breaks it. The log has no update/delete surface —
a business user cannot alter audit history.

## 4. Scoping and redaction

- `query(tenant_id, action=..., correlation_id=...)` returns only that
  tenant's records (cross-tenant reads are empty).
- `redact_detail()` replaces secret/credential/raw-PII keys
  (`api_key`, `token`, `password`, `serial`, `raw_value`, …) with
  `{"redacted": true}`.

## 5. Synthetic verification

The fixture [`tests/fixtures/uad/tenant-device/audit-logging.json`](../../../tests/fixtures/uad/tenant-device/audit-logging.json)
covers all five actions and a second tenant, verified by
[`test_audit_logging.py`](../../../schemas/user-data/audit-logging/test_audit_logging.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/audit-logging/
```

## 6. Dependencies

- **#496 (UAD-E07-WP02-T01)** — supplies the authorization/action model.
