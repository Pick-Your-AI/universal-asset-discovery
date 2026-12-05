# UAD-E11-WP05 — iOS discovery

## Description
Document and implement an iOS capability adapter for permitted device signals.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/760)

## Parent
[UAD-E11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/13)

## Objective and scope
Document and implement an iOS capability adapter for permitted device signals.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Document and implement an iOS capability adapter for permitted device signals.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E11-WP05-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/776)

## Acceptance criteria
- [ ] Return documented OS/device descriptors and explicitly mark device-wide software unavailable to ordinary apps; never infer presence outside scope

## Testing requirements
- Fake unmanaged and managed records plus restricted field response checks

## Deliverables
- `collectors/apple/ios/`
- `docs/architecture/contracts/e11-05-apple-ios.md`
- `tests/fixtures/uad/e11/apple/ios/`
- `tests/contracts/uad/e11/apple/ios/`

## Agent role and prompt
[APPLE_MDM_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/APPLE_MDM_ENGINEER.md) · Prompt ID `UAD-E11-WP05` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E11-WP05.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/760 as APPLE_MDM_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
