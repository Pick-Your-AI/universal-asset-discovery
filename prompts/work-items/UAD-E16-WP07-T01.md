# UAD-E16-WP07-T01 — Bind collection and execution to explicit consent

## Description
Separate passive BOINC/Folding@home discovery from workload execution; store independently versioned opt-in, scope, resource limits, and revocation in user_data.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1209)

## Parent
[UAD-E16-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1193)

## Objective and scope
Separate passive BOINC/Folding@home discovery from workload execution; store independently versioned opt-in, scope, resource limits, and revocation in user_data.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Separate passive BOINC/Folding@home discovery from workload execution; store independently versioned opt-in, scope, resource limits, and revocation in user_data.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E07-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/518)

## Task breakdown
- [UAD-E16-WP07-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1227)
- [UAD-E16-WP07-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1228)

## Acceptance criteria
- [ ] Discovery starts no workload; execution remains denied for missing, revoked, stale, or resource-incomplete permission.

## Testing requirements
- Use an inert fake execution boundary and assert call count zero for discovery and consent-denied cases.

## Deliverables
- `docs/security/consent.md`
- `tests/fixtures/security/consent.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP07-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP07-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1209 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
