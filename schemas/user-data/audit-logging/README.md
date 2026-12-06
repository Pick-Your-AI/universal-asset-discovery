# User Data Audit Logging (UAD-E07-WP20-T01, #525)

Append-only, tamper-evident audit records for sensitive actions (access,
export, correction, deletion, association).

- Each event binds its predecessor in an immutable digest chain; `verify()`
  recomputes the chain and detects any tampering.
- Records are append-only (no update/delete).
- Tenant-scoped reads return only the caller's tenant records.
- Secret, credential and raw-PII detail keys are redacted before persistence.

## Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/user-data/audit-logging/
```
