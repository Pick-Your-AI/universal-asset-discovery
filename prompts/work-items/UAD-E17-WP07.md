# UAD-E17-WP07 — Environment configuration

## Description
Type-check URLs, environment name, tenant defaults, timeout bounds, and required secret reference names. Refuse unresolved references without printing values.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1263)

## Parent
[UAD-E17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/19)

## Objective and scope
Type-check URLs, environment name, tenant defaults, timeout bounds, and required secret reference names. Refuse unresolved references without printing values.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Type-check URLs, environment name, tenant defaults, timeout bounds, and required secret reference names. Refuse unresolved references without printing values.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E17-WP07-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1284)

## Acceptance criteria
- [ ] Production rejects loopback fixture endpoints, disabled TLS policy and unknown environment names before startup.

## Testing requirements
- Validate dev, staging and production sample overlays with dummy references and synthetic invalid cases.

## Deliverables
- `config/environment.schema.json`

## Agent role and prompt
[DEVOPS_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DEVOPS_ENGINEER.md) · Prompt ID `UAD-E17-WP07` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E17-WP07.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1263 as DEVOPS_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
