# UAD-E16-WP21-T01 — Plan defensive security acceptance without adversarial execution

## Description
Build synthetic tests for permissions, tenant isolation, consent, deletion, transport and secret redaction; do not run exploits or live probes.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1223)

## Parent
[UAD-E16-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1207)

## Objective and scope
Build synthetic tests for permissions, tenant isolation, consent, deletion, transport and secret redaction; do not run exploits or live probes.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Build synthetic tests for permissions, tenant isolation, consent, deletion, transport and secret redaction; do not run exploits or live probes.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP21-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1255)
- [UAD-E16-WP21-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1256)

## Acceptance criteria
- [ ] All required controls have named positive, negative and uncertainty cases with traceable artifacts.

## Testing requirements
- Use isolated fabricated records, mock identities and inert dispatch observations.

## Deliverables
- `docs/security/security-tests.md`
- `tests/fixtures/security/security-tests.json`

## Agent role and prompt
[LICENSE_COMPLIANCE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/LICENSE_COMPLIANCE_ENGINEER.md) · Prompt ID `UAD-E16-WP21-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16-WP21-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1223 as LICENSE_COMPLIANCE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
