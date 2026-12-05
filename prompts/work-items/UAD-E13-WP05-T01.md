# UAD-E13-WP05-T01 — Expose authorized org membership and roles with scoped filtering

## Description
Expose authorized org membership and roles with scoped filtering. Deliver the checked contract at docs/architecture/contracts/e13-05-organizations-membership.md and scope implementation or research evidence to services/api/organizations/membership/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/916)

## Parent
[UAD-E13-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/900)

## Objective and scope
Expose authorized org membership and roles with scoped filtering. Deliver the checked contract at docs/architecture/contracts/e13-05-organizations-membership.md and scope implementation or research evidence to services/api/organizations/membership/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Expose authorized org membership and roles with scoped filtering. Deliver the checked contract at docs/architecture/contracts/e13-05-organizations-membership.md and scope implementation or research evidence to services/api/organizations/membership/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E13-WP03-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/914)
- [UAD-E07-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/496)

## Task breakdown
- [UAD-E13-WP05-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/981)
- [UAD-E13-WP05-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/982)

## Acceptance criteria
- [ ] Org collection never returns a nonmember org; role changes use immutable audit context

## Testing requirements
- Mocked membership removal and leader/member difference

## Deliverables
- `services/api/organizations/membership/`
- `docs/architecture/contracts/e13-05-organizations-membership.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP05-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP05-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/916 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
