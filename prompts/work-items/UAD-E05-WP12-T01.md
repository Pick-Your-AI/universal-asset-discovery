# UAD-E05-WP12-T01 — Implement the Explicit workload opt-in deliverable

## Description
Specify a separate future control-plane approval, visible opt-in, revocation/expiry, explicit workload and owner confirmation; no implementation or execution in this phase. Implement the scoped behavior or versioned contract in collectors/foldingathome/explicit-workload-opt-in. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/428)

## Parent
[UAD-E05-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/140)

## Objective and scope
Specify a separate future control-plane approval, visible opt-in, revocation/expiry, explicit workload and owner confirmation; no implementation or execution in this phase. Implement the scoped behavior or versioned contract in collectors/foldingathome/explicit-workload-opt-in. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify a separate future control-plane approval, visible opt-in, revocation/expiry, explicit workload and owner confirmation; no implementation or execution in this phase. Implement the scoped behavior or versioned contract in collectors/foldingathome/explicit-workload-opt-in. Tie the implementation to its source and failure cases, and run the synthetic verification below.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)
- [cbang](https://github.com/CauldronDevelopmentLLC/cbang)

## Dependencies
- [UAD-E05-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/426)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Draft consent event lifecycle and policy handoff, separate from ordinary discovery consent.
- [ ] The implementation or versioned contract passes the named fixture cases.

## Testing requirements
- Review the contract against this case: Simulate missing, stale and withdrawn opt-in with no control-plane call.

## Deliverables
- `collectors/foldingathome/explicit-workload-opt-in`
- `docs/planning/e05/workload-consent.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E05-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E05-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/428 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
