# UAD-E07 — User Data Collection

## Description
Define tenant and user identity, enrollments and platform UUID devices, shared ownership, observations and installed software, consent and rights, retention and auditable history.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/9)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Define tenant and user identity, enrollments and platform UUID devices, shared ownership, observations and installed software, consent and rights, retention and auditable history.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define tenant and user identity, enrollments and platform UUID devices, shared ownership, observations and installed software, consent and rights, retention and auditable history.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E07-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/474)
- [UAD-E07-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/475)
- [UAD-E07-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/476)
- [UAD-E07-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/477)
- [UAD-E07-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/478)
- [UAD-E07-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/479)
- [UAD-E07-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/480)
- [UAD-E07-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/481)
- [UAD-E07-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/482)
- [UAD-E07-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/483)
- [UAD-E07-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/484)
- [UAD-E07-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/485)
- [UAD-E07-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/486)
- [UAD-E07-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/487)
- [UAD-E07-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/488)
- [UAD-E07-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/489)
- [UAD-E07-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/490)
- [UAD-E07-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/501)
- [UAD-E07-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/502)
- [UAD-E07-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/503)

## Acceptance criteria
- [ ] All 20 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the user data collection deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `schemas/user-data`

## Agent role and prompt
[DATA_ARCHITECT](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_ARCHITECT.md) · Prompt ID `UAD-E07` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E07.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/9 as DATA_ARCHITECT. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
