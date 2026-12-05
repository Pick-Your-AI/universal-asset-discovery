# UAD-E13-WP02-T01 — Translate supported session and service identities to typed API principals

## Description
Translate supported session and service identities to typed API principals. Deliver the checked contract at docs/architecture/contracts/e13-02-auth-identity.md and scope implementation or research evidence to services/api/auth/identity/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/913)

## Parent
[UAD-E13-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/897)

## Objective and scope
Translate supported session and service identities to typed API principals. Deliver the checked contract at docs/architecture/contracts/e13-02-auth-identity.md and scope implementation or research evidence to services/api/auth/identity/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Translate supported session and service identities to typed API principals. Deliver the checked contract at docs/architecture/contracts/e13-02-auth-identity.md and scope implementation or research evidence to services/api/auth/identity/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E13-WP02-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/943)
- [UAD-E13-WP02-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/944)

## Acceptance criteria
- [ ] Deny expired and wrong-audience identities; distinguish interactive users from collector credentials without leaking details

## Testing requirements
- Stub identity verifier: expiry, mismatch, bounded key rollover and failed lookup

## Deliverables
- `services/api/auth/identity/`
- `docs/architecture/contracts/e13-02-auth-identity.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP02-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP02-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/913 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
