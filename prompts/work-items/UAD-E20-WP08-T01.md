# UAD-E20-WP08-T01 — Define and verify versioning and compatibility decision

## Description
Specify release, API, collector, fixture and schema version compatibility independently. Use only disposable or synthetic evidence; do not grant operational approval.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1475)

## Parent
[UAD-E20-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1458)

## Objective and scope
Specify release, API, collector, fixture and schema version compatibility independently. Use only disposable or synthetic evidence; do not grant operational approval.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify release, API, collector, fixture and schema version compatibility independently. Use only disposable or synthetic evidence; do not grant operational approval.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E20-WP08-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1499)
- [UAD-E20-WP08-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1500)

## Acceptance criteria
- [ ] Every release records supported versions, public contract changes, retirement windows and upgrade order.
- [ ] The versioning and compatibility decision lists version and input digests, observed outcomes, owner, and explicit non-covered cases.

## Testing requirements
- Feed version records covering additive, breaking and unknown versions to the compatibility matrix; check refusal of unsupported pairings.

## Deliverables
- `docs/release/versioning.md`
- `tests/fixtures/release/e20-wp08/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP08-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP08-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1475 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
