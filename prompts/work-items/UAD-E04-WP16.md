# UAD-E04-WP16 — Integration testing

## Description
Qualify passive BOINC adapter end to end against synthetic mock host/status and isolated queue replay, with no install, benchmark or workload.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/128)

## Parent
[UAD-E04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/6)

## Objective and scope
Qualify passive BOINC adapter end to end against synthetic mock host/status and isolated queue replay, with no install, benchmark or workload.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Qualify passive BOINC adapter end to end against synthetic mock host/status and isolated queue replay, with no install, benchmark or workload.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E04-WP16-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/378)
- [UAD-E04-WP16-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/379)

## Acceptance criteria
- [ ] Deliver contract, platform-limited fixtures and a no-work negative assertion with exactly logged allowlisted operations.

## Testing requirements
- Verify normalized observations/digests, partial host fields, denial, retries and stable replay in offline CI.

## Deliverables
- `docs/planning/e04/tests.md`
- `tests/fixtures/planning/e04/tests.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP16` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP16.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/128 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
