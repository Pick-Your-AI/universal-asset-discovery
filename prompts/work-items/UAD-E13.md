# UAD-E13 — Backend API and Services

## Description
Publish versioned OpenAPI contracts for permissioned identity, inventory, catalog, provenance and search flows with stable pagination and tenant isolation.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/15)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Publish versioned OpenAPI contracts for permissioned identity, inventory, catalog, provenance and search flows with stable pagination and tenant isolation.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Publish versioned OpenAPI contracts for permissioned identity, inventory, catalog, provenance and search flows with stable pagination and tenant isolation.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E13-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/896)
- [UAD-E13-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/897)
- [UAD-E13-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/898)
- [UAD-E13-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/899)
- [UAD-E13-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/900)
- [UAD-E13-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/949)
- [UAD-E13-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/950)
- [UAD-E13-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/951)
- [UAD-E13-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/952)
- [UAD-E13-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/953)
- [UAD-E13-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/954)
- [UAD-E13-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/955)
- [UAD-E13-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/956)
- [UAD-E13-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/957)
- [UAD-E13-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/958)
- [UAD-E13-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/959)
- [UAD-E13-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/960)
- [UAD-E13-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/961)
- [UAD-E13-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/962)
- [UAD-E13-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/963)
- [UAD-E13-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/964)

## Acceptance criteria
- [ ] All 21 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the backend api and services deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `services/api`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/15 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
