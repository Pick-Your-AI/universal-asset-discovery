# E13-03 Synthetic Authorization Policy Fixtures (`UAD-E13-WP03-T01-ST01`)

Synthetic-only offline test fixtures, expected outputs, and negative controls for
[UAD-E13-WP03-T01-ST01](../../../../../../prompts/work-items/UAD-E13-WP03-T01-ST01.md)
(#945), enforcing the centralized deny-by-default authorization contract in
`docs/architecture/contracts/e13-03-auth-policy.md` against
`services/api/auth/policy/`.

## Files

- `cases.json`: Canonical synthetic table-test cases covering:
  - Role derivation from E13-02 principals + authoritative store state
    (`member`, `admin`, `enrolled_collector`, token-scope-less admin demotion,
    store-driven admin demotion).
  - Deny-by-default endpoint authorization across the private `user_data` plane
    (`/api/v1/tenants/{tenant_id}/...`) and shared catalog plane
    (`/api/v1/{hardware,software}/catalog`), including unknown routes (`404`)
    and unlisted methods (`403`).
  - Role/action matrix (`read`, `write`, `delete`) for tenant objects across
    `device`, `observation`, `installation`, and `consent` records, including
    ignoring untrusted request hints on authorized own-object reads.
- `negative-controls.json`: Synthetic negative controls verifying:
  - Cross-tenant object UUID denial (`404 UAD_RESOURCE_NOT_FOUND`) indistinguishable
    from missing object UUIDs (zero existence leakage).
  - Stale membership (revoked, expired, boundary `expires_at == now`, missing,
    and tenant-mismatched) failing closed with `403 UAD_AUTH_FORBIDDEN`.
  - Stale or mismatched collector enrollment (`enrolled=false`, expired,
    boundary `expires_at == now`, missing, and tenant/device binding mismatch)
    failing closed with `403 UAD_AUTH_FORBIDDEN`.
  - Untrusted tenant/owner request hints never escalating privilege or bypassing
    tenant isolation.
  - Store lookup failures failing closed with `503 UAD_DEPENDENCY_UNAVAILABLE`.
  - Non-leaking E13-01 RFC 9457 problem documents (`details == {}`, zero
    exposure of `audit_reason`, foreign UUIDs, or subject IDs).
  - Shared catalog plane rejection when tenant context is supplied
    (`403 UAD_AUTH_TENANT_MISMATCH`).

All identifiers, tenants, subjects, devices, credentials, and timestamps are
strictly synthetic (`"synthetic": true`, `"synthetic_only": true`,
`"contains_real_pii_or_serials": false`).
