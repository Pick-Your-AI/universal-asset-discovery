# UAD-E11-WP07-T01 — Parse approved Apple device-management inventory responses and retain query scope

## Description
Parse approved Apple device-management inventory responses and retain query scope. Starting primary reference: https://support.apple.com/guide/deployment/intro-to-apple-device-management-depc0aadd3fe/web; pin the exact platform/API version during implementation. Deliver the checked contract at docs/architecture/contracts/e11-07-apple-mdm.md and scope implementation or research evidence to collectors/apple/mdm/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/778)

## Parent
[UAD-E11-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/762)

## Objective and scope
Parse approved Apple device-management inventory responses and retain query scope. Starting primary reference: https://support.apple.com/guide/deployment/intro-to-apple-device-management-depc0aadd3fe/web; pin the exact platform/API version during implementation. Deliver the checked contract at docs/architecture/contracts/e11-07-apple-mdm.md and scope implementation or research evidence to collectors/apple/mdm/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Parse approved Apple device-management inventory responses and retain query scope. Starting primary reference: https://support.apple.com/guide/deployment/intro-to-apple-device-management-depc0aadd3fe/web; pin the exact platform/API version during implementation. Deliver the checked contract at docs/architecture/contracts/e11-07-apple-mdm.md and scope implementation or research evidence to collectors/apple/mdm/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP07-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/799)
- [UAD-E11-WP07-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/800)

## Acceptance criteria
- [ ] Output source-scoped records with device/user enrollment, query time and partial-status reason; no device-control commands

## Testing requirements
- Recorded synthetic management responses, pagination and denied/unsupported query cases

## Deliverables
- `collectors/apple/mdm/`
- `docs/architecture/contracts/e11-07-apple-mdm.md`

## Agent role and prompt
[APPLE_MDM_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/APPLE_MDM_ENGINEER.md) · Prompt ID `UAD-E11-WP07-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP07-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/778 as APPLE_MDM_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
