# UAD-E16-WP06-T01 — Publish a field-level collection and storage allowlist

## Description
Preserve permitted raw source lineage, UUID, source identity, observed and ingested times in user_data; omit user names, unit serials and unneeded host details from catalog writes.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1160)

## Parent
[UAD-E16-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1144)

## Objective and scope
Preserve permitted raw source lineage, UUID, source identity, observed and ingested times in user_data; omit user names, unit serials and unneeded host details from catalog writes.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Preserve permitted raw source lineage, UUID, source identity, observed and ingested times in user_data; omit user names, unit serials and unneeded host details from catalog writes.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP06-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1225)
- [UAD-E16-WP06-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1226)

## Acceptance criteria
- [ ] Every field has a purpose, sensitivity classification, destination and retention class; unknown fields cannot silently flow through.

## Testing requirements
- Transform synthetic adapter inputs with extra fields and verify exactly the approved output and rejected-field reason.

## Deliverables
- `docs/security/minimization.md`
- `tests/fixtures/security/minimization.json`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16-WP06-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP06-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1160 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
