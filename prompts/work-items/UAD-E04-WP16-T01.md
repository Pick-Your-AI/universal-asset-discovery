# UAD-E04-WP16-T01 — Specify Integration testing: inputs, expected outputs and owner gates

## Description
Qualify passive BOINC adapter end to end against synthetic mock host/status and isolated queue replay, with no install, benchmark or workload. Deliver contract, platform-limited fixtures and a no-work negative assertion with exactly logged allowlisted operations.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/378)

## Parent
[UAD-E04-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/128)

## Objective and scope
Qualify passive BOINC adapter end to end against synthetic mock host/status and isolated queue replay, with no install, benchmark or workload. Deliver contract, platform-limited fixtures and a no-work negative assertion with exactly logged allowlisted operations.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Qualify passive BOINC adapter end to end against synthetic mock host/status and isolated queue replay, with no install, benchmark or workload. Deliver contract, platform-limited fixtures and a no-work negative assertion with exactly logged allowlisted operations.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
- [UAD-E04-WP11-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/368)
- [UAD-E04-WP13-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/372)
- [UAD-E04-WP14-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/374)
- [UAD-E04-WP15-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/376)

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Deliver contract, platform-limited fixtures and a no-work negative assertion with exactly logged allowlisted operations.

## Testing requirements
- Review the contract against this case: Verify normalized observations/digests, partial host fields, denial, retries and stable replay in offline CI.

## Deliverables
- `docs/planning/e04/tests.md`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP16-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP16-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/378 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
