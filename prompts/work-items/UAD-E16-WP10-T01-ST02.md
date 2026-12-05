# UAD-E16-WP10-T01-ST02 — Test mTLS or equivalent authentication policy

## Description
Where required verify both identities, renewals, and handling of available old/new trust roots.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1234)

## Parent
[UAD-E16-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1212)

## Objective and scope
Where required verify both identities, renewals, and handling of available old/new trust roots.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Where required verify both identities, renewals, and handling of available old/new trust roots.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Wrong host and missing peer identity are rejected without retrying unsecured.

## Testing requirements
- Exercise an isolated loopback certificate suite and inspect sanitized failure codes.

## Deliverables
- `docs/security/encryption-transit.md`
- `tests/fixtures/security/encryption-transit.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP10-T01-ST02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP10-T01-ST02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1234 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
