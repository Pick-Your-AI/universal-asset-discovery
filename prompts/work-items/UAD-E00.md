# UAD-E00 — Project Foundation and Governance

## Description
Provision and verify the canonical repository, Project V2, taxonomy, stable issue manifests, contribution practice and recovery-safe automation.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/2)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Provision and verify the canonical repository, Project V2, taxonomy, stable issue manifests, contribution practice and recovery-safe automation.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Provision and verify the canonical repository, Project V2, taxonomy, stable issue manifests, contribution practice and recovery-safe automation.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E00-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/44)
- [UAD-E00-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/45)
- [UAD-E00-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/46)
- [UAD-E00-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/47)
- [UAD-E00-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/48)
- [UAD-E00-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/49)
- [UAD-E00-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/50)
- [UAD-E00-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/51)
- [UAD-E00-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/52)
- [UAD-E00-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/53)
- [UAD-E00-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/54)
- [UAD-E00-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/55)
- [UAD-E00-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/56)

## Acceptance criteria
- [ ] All 13 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the project foundation and governance deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `docs/architecture/github-project.md`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/2 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
