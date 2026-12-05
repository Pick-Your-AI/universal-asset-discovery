# UAD-E00-WP04-T01 — Specify Reference project configuration capture: inputs, expected outputs and owner gates

## Description
Capture allowlisted metadata only: field types/options, visible view/group rules and supported automation settings; never clone members or issue bodies. Deliver a redacted, versioned reference snapshot and feature gap list showing unsupported API view/automation properties.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/156)

## Parent
[UAD-E00-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/47)

## Objective and scope
Capture allowlisted metadata only: field types/options, visible view/group rules and supported automation settings; never clone members or issue bodies. Deliver a redacted, versioned reference snapshot and feature gap list showing unsupported API view/automation properties.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Capture allowlisted metadata only: field types/options, visible view/group rules and supported automation settings; never clone members or issue bodies. Deliver a redacted, versioned reference snapshot and feature gap list showing unsupported API view/automation properties.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E00-WP01-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/150)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Deliver a redacted, versioned reference snapshot and feature gap list showing unsupported API view/automation properties.

## Testing requirements
- Review the contract against this case: Snapshot with hidden user fields redacts them; inaccessible settings remain unknown.

## Deliverables
- `docs/planning/e00/reference-project.md`

## Agent role and prompt
[TECHNICAL_PROGRAM_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/TECHNICAL_PROGRAM_MANAGER.md) · Prompt ID `UAD-E00-WP04-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E00-WP04-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/156 as TECHNICAL_PROGRAM_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
