# UAD-E01-WP17-T01 — Specify Privacy requirements: inputs, expected outputs and owner gates

## Description
Define data minimization, purpose limitation and separate per-source consent; choose explicit retention and export semantics, with legal decisions pending owner review. Publish private/public field classification and revoke/delete data flow.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/229)

## Parent
[UAD-E01-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/74)

## Objective and scope
Define data minimization, purpose limitation and separate per-source consent; choose explicit retention and export semantics, with legal decisions pending owner review. Publish private/public field classification and revoke/delete data flow.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Define data minimization, purpose limitation and separate per-source consent; choose explicit retention and export semantics, with legal decisions pending owner review. Publish private/public field classification and revoke/delete data flow.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Publish private/public field classification and revoke/delete data flow.

## Testing requirements
- Review the contract against this case: Synthetic seeded account identifiers, secrets and serials may not leak into catalog or logs.

## Deliverables
- `docs/planning/e01/privacy.md`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP17-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP17-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/229 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
