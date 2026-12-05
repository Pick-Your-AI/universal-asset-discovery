# UAD-E04-WP04 — Host metadata collection

## Description
Read allowlisted host fields from synthetic GUI RPC host info; exclude account names, hostnames where unnecessary, serial and network identifiers.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/115)

## Parent
[UAD-E04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/6)

## Objective and scope
Read allowlisted host fields from synthetic GUI RPC host info; exclude account names, hostnames where unnecessary, serial and network identifiers.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Read allowlisted host fields from synthetic GUI RPC host info; exclude account names, hostnames where unnecessary, serial and network identifiers.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E04-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/354)
- [UAD-E04-WP04-T02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/355)

## Acceptance criteria
- [ ] Produce host claims with CPU count/memory units and source evidence, with null for absent fields.

## Testing requirements
- Fixture includes missing OS version, unusually large byte values and redaction sentinels.

## Deliverables
- `docs/planning/e04/host.md`
- `tests/fixtures/planning/e04/host.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E04-WP04` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E04-WP04.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/115 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
