# uad_agent_authentication — Tenant-bound agent authentication contract

Tenant-bound, least-privilege, revocable agent identity with OS credential storage (UAD-E03-WP12-T01, #314). Python 3.12+, standard library only.

Rules:

- Enrollment provisions a short-lived credential for the single least-privilege role `collector`; the token is returned once at provisioning and stored in OS credential storage (backend reference only).
- Cross-tenant tokens, expired credentials and revoked agents cannot submit; renewal requires the current token and rotates it; revocation requires a tenant administrator and is permanent.
- No secrets in envelopes or logs: envelopes carrying secret keys are refused and every diagnostic is redacted.
- All tokens are synthetic fake strings (`fake-token-…`); no real key material exists anywhere.

The work-item path `packages/agent-runtime/authentication/` holds a pointer README only; this underscored package is the importable implementation.
