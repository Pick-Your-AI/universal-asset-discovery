# UAD-E14-WP12-T01 — Write append-only raw envelopes with bounded payload and digest

## Description
Write append-only raw envelopes with bounded payload and digest. Deliver the checked contract at docs/architecture/contracts/e14-12-raw-observations.md and scope implementation or research evidence to db/raw/observations/.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1025)

## Parent
[UAD-E14-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1012)

## Objective and scope
Write append-only raw envelopes with bounded payload and digest. Deliver the checked contract at docs/architecture/contracts/e14-12-raw-observations.md and scope implementation or research evidence to db/raw/observations/.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Write append-only raw envelopes with bounded payload and digest. Deliver the checked contract at docs/architecture/contracts/e14-12-raw-observations.md and scope implementation or research evidence to db/raw/observations/.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
- [UAD-E14-WP02-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1015)

## Task breakdown
- [UAD-E14-WP12-T01-ST01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1063)
- [UAD-E14-WP12-T01-ST02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1064)

## Acceptance criteria
- [ ] Preserve original source/time/version in tenant schema; encrypted restricted reads and redaction/retention hooks are explicit

## Testing requirements
- Byte-roundtrip, digest tamper, revoked read and oversized envelope

## Deliverables
- `db/raw/observations/`
- `docs/architecture/contracts/e14-12-raw-observations.md`

## Agent role and prompt
[DATABASE_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATABASE_ENGINEER.md) · Prompt ID `UAD-E14-WP12-T01` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E14-WP12-T01.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1025 as DATABASE_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
