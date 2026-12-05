# UAD-E13-WP21-T01 — Assemble isolated integration harness covering read, enroll, ingest and leave flows

## Description
Assemble isolated integration harness covering read, enroll, ingest and leave flows. Deliver the checked contract at docs/architecture/contracts/e13-21-testing-integration.md and scope implementation or research evidence to services/api/testing/integration/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/980)

## Parent
[UAD-E13-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/964)

## Objective and scope
Assemble isolated integration harness covering read, enroll, ingest and leave flows. Deliver the checked contract at docs/architecture/contracts/e13-21-testing-integration.md and scope implementation or research evidence to services/api/testing/integration/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Assemble isolated integration harness covering read, enroll, ingest and leave flows. Deliver the checked contract at docs/architecture/contracts/e13-21-testing-integration.md and scope implementation or research evidence to services/api/testing/integration/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E13-WP18-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/977)
- [UAD-E13-WP20-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/979)

## Task breakdown
- [UAD-E13-WP21-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1039)
- [UAD-E13-WP21-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1040)

## Acceptance criteria
- [ ] Verify policy and OpenAPI together against ephemeral services and make coverage gaps explicit

## Testing requirements
- Synthetic two-tenant journey, invalid receipt replay, revoke and scope drift

## Deliverables
- `services/api/testing/integration/`
- `docs/architecture/contracts/e13-21-testing-integration.md`

## Agent role and prompt
[API_BACKEND_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/API_BACKEND_ENGINEER.md) · Prompt ID `UAD-E13-WP21-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E13-WP21-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/980 as API_BACKEND_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
