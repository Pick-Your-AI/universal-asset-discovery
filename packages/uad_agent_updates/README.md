# uad_agent_updates — Signed agent update contract

Signed artifact verification, staged installation and compatibility policy for UAD agent software (UAD-E03-WP13-T01, #316). Python 3.12+, standard library only.

Rules:

- Manifests are agent-scoped only; upstream client artifacts are refused.
- HMAC-SHA256 signatures over the canonical manifest body, bound to a key id; synthetic keys derive deterministically from the key id (no key material in fixtures).
- Staged installation: version/schema/channel gates plus artifact hash verification before staging; the prior version stays active until a successful commit.
- A stable agent never accepts a beta manifest; channels never widen automatically.
- Interrupted updates: a tampered staged artifact fails the commit and is discarded on recovery; the prior version remains recoverable throughout.

The work-item path `packages/agent-runtime/agent-updates/` holds a pointer README only; this underscored package is the importable implementation.
