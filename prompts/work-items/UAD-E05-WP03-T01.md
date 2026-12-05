# UAD-E05-WP03-T01 — Specify Client architecture assessment: inputs, expected outputs and owner gates

## Description
Observe only a pre-existing authorized client, with version/packaging evidence and an explicit unsupported state when passive access cannot be proven. Design read-only discovery state machine with no service install/start/configuration or default-account enrollment.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/384)

## Parent
[UAD-E05-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/131)

## Objective and scope
Observe only a pre-existing authorized client, with version/packaging evidence and an explicit unsupported state when passive access cannot be proven. Design read-only discovery state machine with no service install/start/configuration or default-account enrollment.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Observe only a pre-existing authorized client, with version/packaging evidence and an explicit unsupported state when passive access cannot be proven. Design read-only discovery state machine with no service install/start/configuration or default-account enrollment.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
- [UAD-E05-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/380)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Design read-only discovery state machine with no service install/start/configuration or default-account enrollment.

## Testing requirements
- Review the contract against this case: Missing, stopped, unsupported and permission-denied fixtures show zero client side effects.

## Deliverables
- `docs/planning/e05/client.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP03-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP03-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/384 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
