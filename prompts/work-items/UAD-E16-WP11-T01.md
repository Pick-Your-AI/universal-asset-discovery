# UAD-E16-WP11-T01 — Specify secret issuance, storage, and rotation

## Description
Keep deployment, key management and collector credentials outside repos, local reports and telemetry; use per-environment restricted references.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1213)

## Parent
[UAD-E16-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1197)

## Objective and scope
Keep deployment, key management and collector credentials outside repos, local reports and telemetry; use per-environment restricted references.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Keep deployment, key management and collector credentials outside repos, local reports and telemetry; use per-environment restricted references.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP11-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1235)
- [UAD-E16-WP11-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1236)

## Acceptance criteria
- [ ] Secret references resolve only within the intended role/environment and never echo their values.

## Testing requirements
- Use fabricated sentinel strings and mock resolver permissions, checking logs and error bodies for exposure.

## Deliverables
- `docs/security/secrets.md`
- `tests/fixtures/security/secrets.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP11-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP11-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1213 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
