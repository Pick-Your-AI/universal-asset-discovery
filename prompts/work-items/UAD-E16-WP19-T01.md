# UAD-E16-WP19-T01 — Bind upstream attribution to exact source

## Description
Record component name, immutable source revision, authorship, license text reference and local modifications wherever applicable.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1221)

## Parent
[UAD-E16-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1205)

## Objective and scope
Record component name, immutable source revision, authorship, license text reference and local modifications wherever applicable.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Record component name, immutable source revision, authorship, license text reference and local modifications wherever applicable.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP19-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1251)
- [UAD-E16-WP19-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1252)

## Acceptance criteria
- [ ] Vendored examples and source derivatives are traceable to exact upstream reference and modification status.

## Testing requirements
- Compare an artificial vendored text and its recorded source digest; detect late drift.

## Deliverables
- `docs/security/attribution.md`
- `tests/fixtures/security/attribution.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E16-WP19-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP19-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1221 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
