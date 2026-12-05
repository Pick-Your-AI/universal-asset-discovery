# UAD-E06-WP08 — Hardware catalog matching

## Description
Link normalized observations to E08 catalog identity via an existing evidence-backed candidate API. Retain match rule, catalog version, contenders and confidence; missing or tied revisions remain unresolved. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named gate: hardware catalog match contract (Dot 2 E08); call stub until owner and version are pinned.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/410)

## Parent
[UAD-E06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/8)

## Objective and scope
Link normalized observations to E08 catalog identity via an existing evidence-backed candidate API. Retain match rule, catalog version, contenders and confidence; missing or tied revisions remain unresolved. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named gate: hardware catalog match contract (Dot 2 E08); call stub until owner and version are pinned.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Link normalized observations to E08 catalog identity via an existing evidence-backed candidate API. Retain match rule, catalog version, contenders and confidence; missing or tied revisions remain unresolved. Passive Phase 1 only: synthetic replay with no workload, credentials, live endpoints or execution claim. Preserve original observation time, ingestion time, device UUID, source record and adapter/schema versions for every admitted observation. Named gate: hardware catalog match contract (Dot 2 E08); call stub until owner and version are pinned.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
- [boinc](https://github.com/BOINC/boinc)
- [foldingathome](https://github.com/FoldingAtHome/fah-client-bastet)

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E06-WP08-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/447)

## Acceptance criteria
- [ ] Candidate link is reproducible and revision stays null unless uniquely supported; source values remain unchanged.

## Testing requirements
- Match exact synthetic PCI tuple, ambiguous same vendor/device, whitespace-only alias, and a no-match record.

## Deliverables
- `docs/planning/initial-inventory/hardware-catalog-matching.md`
- `tests/fixtures/uad/initial-inventory/hardware-catalog-matching.json`

## Agent role and prompt
[INTEGRATION_TESTER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/INTEGRATION_TESTER.md) · Prompt ID `UAD-E06-WP08` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E06-WP08.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/410 as INTEGRATION_TESTER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
