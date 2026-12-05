# UAD-E16-WP09-T01 — Define at-rest encryption and keys by data class

## Description
Specify encrypted databases, backup storage, local durable collector queues, and encryption responsibility where platform facilities differ.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1211)

## Parent
[UAD-E16-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1195)

## Objective and scope
Specify encrypted databases, backup storage, local durable collector queues, and encryption responsibility where platform facilities differ.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify encrypted databases, backup storage, local durable collector queues, and encryption responsibility where platform facilities differ.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP09-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1231)
- [UAD-E16-WP09-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1232)

## Acceptance criteria
- [ ] All durable sensitive copies have an encryption control or an explicit unsupported/not-admitted disposition.

## Testing requirements
- Review a synthetic storage inventory; a missing backup or local queue encryption claim blocks rollout.

## Deliverables
- `docs/security/encryption-rest.md`
- `tests/fixtures/security/encryption-rest.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP09-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP09-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1211 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
