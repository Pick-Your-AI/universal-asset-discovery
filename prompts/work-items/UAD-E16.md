# UAD-E16 — Security, Privacy, Licensing and Compliance

## Description
Specify and verify tenant isolation, collection minimization, auditable consent, deletion, security controls, supply-chain evidence and upstream licensing before code reuse.

## Context
[Pick-Your-AI/universal-asset-discovery](https://github.com/Pick-Your-AI/universal-asset-discovery) · [Three collections](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/docs/architecture/three-collections.md)
 · [Live issue](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/18)

## Parent
[UAD-000](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1)

## Objective and scope
Specify and verify tenant isolation, collection minimization, auditable consent, deletion, security controls, supply-chain evidence and upstream licensing before code reuse.

## Non-goals
Work owned by adjacent issues, live user or device data, and unrelated interface changes.

## Requirements and implementation guidance
Specify and verify tenant isolation, collection minimization, auditable consent, deletion, security controls, supply-chain evidence and upstream licensing before code reuse.

## Architectural constraints
PostgreSQL separates user_data, hardware_catalog, and software_catalog. Keep unit-specific records inside user_data. Preserve source payload lineage and keep unverified fields explicit. Passive discovery requires a separate opt-in before compute participation. Use synthetic or sanitized fixtures.

## Upstream references
Read the upstream contracts linked by the parent issue.

## Dependencies
No required blocking issue.

## Task breakdown
- [UAD-E16-WP01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1139)
- [UAD-E16-WP02](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1140)
- [UAD-E16-WP03](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1141)
- [UAD-E16-WP04](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1142)
- [UAD-E16-WP05](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1143)
- [UAD-E16-WP06](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1144)
- [UAD-E16-WP07](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1193)
- [UAD-E16-WP08](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1194)
- [UAD-E16-WP09](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1195)
- [UAD-E16-WP10](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1196)
- [UAD-E16-WP11](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1197)
- [UAD-E16-WP12](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1198)
- [UAD-E16-WP13](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1199)
- [UAD-E16-WP14](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1200)
- [UAD-E16-WP15](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1201)
- [UAD-E16-WP16](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1202)
- [UAD-E16-WP17](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1203)
- [UAD-E16-WP18](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1204)
- [UAD-E16-WP19](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1205)
- [UAD-E16-WP20](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1206)
- [UAD-E16-WP21](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1207)
- [UAD-E16-WP22](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1208)

## Acceptance criteria
- [ ] All 22 work packages pass their linked verification criteria.
- [ ] Integration evidence resolves interface, privacy and release-readiness risks for this epic.

## Testing requirements
- Review the security, privacy, licensing and compliance deliverables against the milestone gate and linked acceptance results.

## Deliverables
- `docs/security`

## Agent role and prompt
[SECURITY_ENGINEER](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/roles/SECURITY_ENGINEER.md) · Prompt ID `UAD-E16` · [Work-item prompt](https://github.com/Pick-Your-AI/universal-asset-discovery/blob/main/prompts/work-items/UAD-E16.md)

## Agent execution prompt
```text
Execute https://github.com/Pick-Your-AI/universal-asset-discovery/issues/18 as SECURITY_ENGINEER. Read the live issue, parent, native children, blocking issues and docs/architecture/three-collections.md. Read the role and work-item prompts. Implement the scoped deliverables, run the listed checks, and open or update a PR linking this issue. Report evidence and failures before requesting closure.
```

## Definition of done
The deliverable is reviewed, required checks pass, and the issue links to evidence for each acceptance criterion.

## Evidence and handoff
Link the PR, exact commit, changed paths, commands and results. Explain any failed checks, outstanding
acceptance criteria, follow-up scope or newly discovered dependency before transferring ownership.
