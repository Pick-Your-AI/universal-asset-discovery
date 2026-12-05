# UAD-E12-WP04 — Schema validation

## Description
Validate envelope/version and per-source payload with explicit unknown rules.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/836)

## Parent
[UAD-E12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/14)

## Objective and scope
Validate envelope/version and per-source payload with explicit unknown rules.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Validate envelope/version and per-source payload with explicit unknown rules.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E12-WP04-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/856)

## Acceptance criteria
- [ ] Distinguish malformed, unknown extension and unsupported version; retain valid observed/received timestamps without inventing missing values

## Testing requirements
- Canonical fixtures for skew, schema mismatch, unknown extension and oversized nested data

## Deliverables
- `services/ingest/validate/envelope/`
- `docs/architecture/contracts/e12-04-validate-envelope.md`
- `tests/fixtures/uad/e12/validate/envelope/`
- `tests/contracts/uad/e12/validate/envelope/`

## Agent role and prompt
[DATA_INGESTION_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/DATA_INGESTION_ENGINEER.md) · Prompt ID `UAD-E12-WP04` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E12-WP04.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/836 as DATA_INGESTION_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
