# UAD-E01-WP08-T01 — Specify BOINC research: inputs, expected outputs and owner gates

## Description
Map BOINC GUI RPC supported status/host calls, transport and platform caveats to required fields; identify mutation surfaces as excluded. Source: https://github.com/BOINC/boinc/wiki/GuiRpcProtocol. Create version-checked, read-only capability matrix with field-level upstream references.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/190)

## Parent
[UAD-E01-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/65)

## Objective and scope
Map BOINC GUI RPC supported status/host calls, transport and platform caveats to required fields; identify mutation surfaces as excluded. Source: https://github.com/BOINC/boinc/wiki/GuiRpcProtocol. Create version-checked, read-only capability matrix with field-level upstream references.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Map BOINC GUI RPC supported status/host calls, transport and platform caveats to required fields; identify mutation surfaces as excluded. Source: https://github.com/BOINC/boinc/wiki/GuiRpcProtocol. Create version-checked, read-only capability matrix with field-level upstream references.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Create version-checked, read-only capability matrix with field-level upstream references.

## Testing requirements
- Review the contract against this case: Test representative host XML fixtures and absent/auth-denied stubs; no BOINC client command runs.

## Deliverables
- `docs/planning/e01/boinc-research.md`

## Agent role and prompt
[PRODUCT_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/PRODUCT_MANAGER.md) · Prompt ID `UAD-E01-WP08-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E01-WP08-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/190 as PRODUCT_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
