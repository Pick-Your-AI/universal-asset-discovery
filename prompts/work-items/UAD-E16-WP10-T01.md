# UAD-E16-WP10-T01 — Require authenticated encrypted network transports

## Description
Assign authenticated TLS to collector/API, service/database, and operational management links; document offline/local exceptions narrowly.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1212)

## Parent
[UAD-E16-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1196)

## Objective and scope
Assign authenticated TLS to collector/API, service/database, and operational management links; document offline/local exceptions narrowly.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Assign authenticated TLS to collector/API, service/database, and operational management links; document offline/local exceptions narrowly.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP10-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1233)
- [UAD-E16-WP10-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1234)

## Acceptance criteria
- [ ] Plaintext remote endpoints and untrusted fixture certificate chains fail closed.

## Testing requirements
- Use loopback synthetic certificates and test refusal, success and certificate expiration.

## Deliverables
- `docs/security/encryption-transit.md`
- `tests/fixtures/security/encryption-transit.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP10-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP10-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1212 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
