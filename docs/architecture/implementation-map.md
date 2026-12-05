# Monorepository implementation map

| Path | Responsibility |
| --- | --- |
| `collectors/` | Passive discovery adapters using an approved source interface and explicit capability status |
| `packages/` | Collector SDK, agent runtime, identity, normalization, lineage and matching |
| `schemas/` and `database/` | Versioned canonical contracts, PostgreSQL boundaries, migrations and synthetic seeds |
| `services/` | Ingestion, catalog management, API and search with scoped permissions |
| `apps/` | Accessible user dashboard and authorized administration |
| `infrastructure/` | Development, test, deployment, monitoring and backup |
| `tests/` | Unit, integration, contract, end-to-end and platform evidence |
| `project/` and `scripts/github/` | Delivery inventory, manifests and reproducible GitHub provisioning |
| `prompts/` | Orchestration, role prompts, invocation templates and issue prompts |
| `third-party/` | Reviewed notices, licenses and release SBOMs |
