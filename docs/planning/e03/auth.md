# Agent Authentication Specification (`UAD-E03-WP12-T01`)

- **Issue**: `#314` (`UAD-E03-WP12-T01`), Parent `#106` (`UAD-E03-WP12`)
- **Role**: `COLLECTOR_RUNTIME_ENGINEER`
- **Contract Package**: [`packages/uad_agent_authentication/`](../../../packages/uad_agent_authentication/README.md)
- **Work-item Pointer**: [`packages/agent-runtime/authentication/README.md`](../../../packages/agent-runtime/authentication/README.md) (zero Python files)
- **Synthetic Fixture**: [`tests/fixtures/planning/e03/agent-authentication.json`](../../../tests/fixtures/planning/e03/agent-authentication.json)
- **Dependency**: #312 (agent lifecycle/rollback), three-collection isolation (`docs/architecture/three-collections.md`).

## Core Invariants

1. **Tenant-bound identity**: every agent identity carries a tenant; a token presented under a different tenant is refused (`cross_tenant_credential`).
2. **Least privilege**: enrollment accepts the single role `collector`; any other role refuses (`invalid_role`).
3. **Short-lived credentials**: enrollment and renewal issue credentials with a 3600-second TTL; submission at or after expiry refuses (`expired_credential`).
4. **Revocable**: a tenant administrator revokes an agent permanently; a revoked agent can neither submit nor renew (`revoked_agent`).
5. **OS credential storage**: the contract records only the storage backend reference (`system_keychain`); the raw token is returned once at provisioning, never in envelopes or logs.
6. **No secrets in envelopes or logs**: envelopes carrying secret keys (`token`, `secret`, `credential`, `password`, `api_key`, `private_key`) refuse (`secret_in_envelope`); every diagnostic and refusal is redacted. All tokens are synthetic fake strings (`fake-token-<hex12>`); no real key material exists.

## Input Contract

`AgentAuthStore.apply(operation)` accepts:

- `register_tenant_admin`: `{tenant_id, account_id}`
- `enroll`: `{agent_id, tenant_id, role, nonce?, issued_at}` → provisioning response with the token exactly once
- `store_os_credential`: `{agent_id, backend?}` → backend reference only
- `submit`: `{agent_id, tenant_id, token, at, envelope}`
- `renew`: `{agent_id, tenant_id, token, at, nonce?}` → rotated token
- `revoke`: `{agent_id, tenant_id, actor}`

Refusals: `cross_tenant_credential`, `expired_credential`, `revoked_agent`, `invalid_credential`, `secret_in_envelope`, `invalid_role`, `unauthorized_revoker`, `duplicate_enrollment`, `unknown_agent`, `invalid_shape`, `unknown_operation`.

## Expected Output Shape

- **Accepted**: `{disposition: "accepted", reason: "ok", [provisioning|diagnostic|credential_reference]}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>}` — never containing the token.
- `assert_no_secret_in_diagnostic(result, token)` is the exported redaction assertion used by tests.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `AA-001` | enroll | short-lived fake token, TTL 3600 |
| `AA-002` | valid submit | accepted, redacted diagnostic |
| `AA-003` | cross-tenant token | `cross_tenant_credential` |
| `AA-004` | expired credential | `expired_credential` |
| `AA-005` | revoked agent submit | `revoked_agent` |
| `AA-006` | revoked agent renew | `revoked_agent` |
| `AA-007` | renewal rotation | new fake token |
| `AA-008` | envelope with secret key | `secret_in_envelope` |
| `AA-009` | unknown agent | `cross_tenant_credential` |
| `AA-010` | non-collector role | `invalid_role` |
| `AA-011` | non-admin revoker | `unauthorized_revoker` |
| `AA-012` | OS credential storage | backend reference without token |
| `AA-013` | duplicate enrollment | `duplicate_enrollment` |
| `AA-014` | wrong token value | `invalid_credential` |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Specify enrollment, short-lived credential renewal and revocation error paths with fake tokens only | Operations above; `AA-001`, `AA-004`, `AA-005`, `AA-006`, `AA-007`, `AA-011`, `AA-013`, `AA-014` | `pytest -q packages/uad_agent_authentication/` |
| Implementation passes the named fixture cases | 14 fixture cases replayed | `test_fixture_cases_replay` |
| Testing requirement: cross-tenant token, expired credential and revoked agent cannot submit; redaction assertion verifies no secret in diagnostic | `AA-003`..`AA-005`; `test_cross_tenant_expired_and_revoked_agents_cannot_submit`; `test_redaction_assertion_verifies_no_secret_in_diagnostic` | `pytest -q packages/uad_agent_authentication/` |
