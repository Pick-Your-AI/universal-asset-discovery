# E13-19 Synthetic Rate Limiting and Budget Fixtures (`UAD-E13-WP19-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E13-WP19-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP19-T01-ST01.md)
(#1035), exercising the contract in
`docs/architecture/contracts/e13-19-limits-budgets.md` against the parent T01
module `services/api/limits/budgets/limits_budgets.py` (`UAD-E13-WP19-T01`, #978).

## Files

- `cases.json`: Canonical synthetic rate-limiting and budget scenarios covering:
  - `bounded_burst`: `catalog_read` (`100/s`, burst `20`) burst allowance and
    denial with `retry_after_seconds` guidance.
  - `operation_class_isolation`: Distinct caps between `ingestion` (`10/s`,
    burst `5`) and `catalog_read` (`100/s`, burst `20`) for the same
    `(principal, tenant)`.
  - `concurrent_callers`: Interleaved concurrent callers on a deterministic
    virtual clock across multiple principals and tenants without cross-caller
    exhaustion.
  - `tenant_isolation`: Same principal across two tenants where exhausting one
    tenant's budget never throttles the other tenant.
  - `limit_rollover`: Deterministic virtual-clock token refill across
    sub-threshold partial refill, exact threshold recovery, multi-token refill,
    and burst-ceiling clamping.
  - `untrusted_headers`: Case-insensitive detection and bypass of client-supplied
    `x-rate-limit-*` and `x-forwarded-for` headers while ignoring benign
    non-rate-limit headers.
- `negative-controls.json`: Synthetic negative controls verifying fail-closed
  behavior and invariants:
  - Unknown/empty/case-mismatched operation classes raise `ValueError`.
  - Forged `x-rate-limit-*` and rotating `x-forwarded-for` headers cannot expand
    bursts or bypass denials.
  - Virtual-clock rewind (`now < last`) does not mint or subtract tokens.
  - Long idle rollover clamps strictly at `burst` ceiling.
  - Sub-threshold virtual-clock advances remain denied with exact
    `retry_after_seconds`.
  - Injectable virtual clock is consulted when `now` is omitted.
  - Caller `headers` dictionary is never mutated in place.
  - Contract limit & untrusted-header invariants hold (`catalog_read` !=
    `ingestion`, tenant/principal isolation).

All principal IDs, tenant IDs, IP addresses (RFC 5737 documentation ranges),
and header values are strictly synthetic (`"synthetic": true`,
`"synthetic_only": true`, `"contains_real_pii_or_serials": false`).
