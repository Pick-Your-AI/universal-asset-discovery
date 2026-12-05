# Agent Instructions

## Mission
Build the Universal Asset & Computational Discovery Platform in this canonical monorepository.

## Mandatory architecture
Keep three logically independent PostgreSQL schemas: `user_data`, `hardware_catalog`, and `software_catalog`. User/device observations and installations belong only in `user_data`; catalog records describe products, never individual physical units. Preserve raw observations, source attribution, observation/ingestion timestamps, collector/schema versions, normalized values, and confidence.

## Execution discipline
1. Read the assigned issue, parent, children, dependencies, and relevant architecture documents before changing code.
2. Work only within the assigned scope. Do not silently expand it.
3. Do not fabricate hardware revisions, specifications, platform support, or test results.
4. Keep discovery passive. BOINC/Folding@home workload execution requires explicit opt-in and resource controls.
5. Preserve privacy, consent, tenant isolation, and data lifecycle requirements.
6. Add tests and documentation with implementation.
7. Report files changed, tests run/results, acceptance evidence, remaining work, and discovered dependencies.
8. Do not mark work complete without verifiable evidence.

## Upstream integration
Prefer maintained adapters and documented dependencies. Audit licenses and transitive dependencies before copying upstream code. Do not vendor upstream repositories wholesale.

## Security
Never commit credentials, personal inventory, telemetry, or real device records. Use sanitized fixtures. Apply least privilege and secure transport.
