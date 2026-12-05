# UAD-E20-WP18 — Platform expansion

## Description
Add a review intake for new platforms after core acceptance, based on authorized native capabilities rather than inferred parity.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1516)

## Parent
[UAD-E20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/41)

## Objective and scope
Add a review intake for new platforms after core acceptance, based on authorized native capabilities rather than inferred parity.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Add a review intake for new platforms after core acceptance, based on authorized native capabilities rather than inferred parity.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E20-WP18-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1521)

## Acceptance criteria
- [ ] One candidate decision contains permission, deployment packaging, unsupported cases, device privacy and a verified local acceptance method.

## Testing requirements
- Compare a supported and an unsupported fictional platform proposal; check unverified capabilities are not promoted.

## Deliverables
- `docs/release/platform-expansion.md`
- `tests/fixtures/release/e20-wp18/receipt.json`

## Agent role and prompt
[RELEASE_MANAGER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/RELEASE_MANAGER.md) · Prompt ID `UAD-E20-WP18` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E20-WP18.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1516 as RELEASE_MANAGER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
