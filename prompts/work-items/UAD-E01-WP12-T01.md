# UAD-E01-WP12-T01 — Specify Mobile platform research: inputs, expected outputs and owner gates

## Description
Compare Android scoped inventory and iOS sandbox/managed-device scope; no app visibility or attestation capability assumed. Start at official Android package visibility and Apple DeviceCheck docs. Mark OS version, permissions, managed enrollment and store-policy requirements; attestation is not inventory.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/219)

## Parent
[UAD-E01-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/69)

## Objective and scope
Compare Android scoped inventory and iOS sandbox/managed-device scope; no app visibility or attestation capability assumed. Start at official Android package visibility and Apple DeviceCheck docs. Mark OS version, permissions, managed enrollment and store-policy requirements; attestation is not inventory.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Compare Android scoped inventory and iOS sandbox/managed-device scope; no app visibility or attestation capability assumed. Start at official Android package visibility and Apple DeviceCheck docs. Mark OS version, permissions, managed enrollment and store-policy requirements; attestation is not inventory.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Mark OS version, permissions, managed enrollment and store-policy requirements; attestation is not inventory.

## Testing requirements
- Review the contract against this case: Differentiate denied package visibility, privacy-limited application data and unsupported device types.

## Deliverables
- `docs/planning/e01/mobile-research.md`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/219 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
