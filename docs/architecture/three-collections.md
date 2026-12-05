# Three independent collections

## 1. User Data Collection
Owns user and tenant identities, enrollments, platform-generated device UUIDs, user-device relationships, device observations, hardware observations, software installations, permitted usage/computational telemetry, consent, retention, correction, export, deletion, and audit history. Physical serial numbers, if collected lawfully and necessary, remain protected here.

## 2. Universal Hardware Catalog
Owns manufacturers, product families, models, SKUs, generations, revisions, identifiers (PCI/USB/SMBIOS and others), aliases, specifications, source references, confidence, verification, corrections, merges, and catalog history. It describes distinct products and revisions, not individual physical units. Unknown revisions remain unknown until evidenced.

## 3. Universal Software Catalog
Owns publishers, products, families, editions, releases, versions, builds, architectures, platform compatibility, package identifiers/managers, dependencies and constraints, SPDX/license metadata, aliases, lifecycle/end-of-life, advisories, provenance, and catalog history. Individual installations remain in User Data.

## Shared canonical envelope
Every observation carries `source_id`, `source_record_id`, `device_id` where applicable, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id` where matched, `match_confidence`, and data-quality metadata.

Normalization and deduplication must never destroy raw evidence or source provenance. PostgreSQL is the initial database with independent `user_data`, `hardware_catalog`, and `software_catalog` schemas and separate access controls/lifecycle policies.
