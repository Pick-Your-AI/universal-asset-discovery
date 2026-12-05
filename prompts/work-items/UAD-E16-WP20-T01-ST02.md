# UAD-E16-WP20-T01-ST02 — Verify notices in packaged artifacts

## Description
Inspect release layout and bind notice checksum to its release evidence record.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1254)

## Parent
[UAD-E16-WP20-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1222)

## Objective and scope
Inspect release layout and bind notice checksum to its release evidence record.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Inspect release layout and bind notice checksum to its release evidence record.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
This issue is the independently executable unit.

## Acceptance criteria
- [ ] Every notice attachment has the expected text and digest without collapsed version-specific obligations.

## Testing requirements
- Unpack a fixture artifact using safe local tooling and check its notice index.

## Deliverables
- `docs/security/notices.md`
- `tests/fixtures/security/notices.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E16-WP20-T01-ST02` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP20-T01-ST02.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1254 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
