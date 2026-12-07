# Field-Level Collection and Storage Allowlist (`UAD-E16-WP06-T01`)

- **Issue:** [#1160](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1160) (`UAD-E16-WP06-T01`), Parent [#1144](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1144) (`UAD-E16-WP06`)
- **Subtasks:** [#1225](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1225) (`UAD-E16-WP06-T01-ST01`: Classify source fields), [#1226](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1226) (`UAD-E16-WP06-T01-ST02`: Gate catalog projections)
- **Fixture:** [`tests/fixtures/security/minimization.json`](../../tests/fixtures/security/minimization.json) (synthetic only, zero real PII, serials, or credentials)
- **Test suite:** [`docs/security/test_e16_wp06_publish_a_field_level_collection_and_storage_all.py`](test_e16_wp06_publish_a_field_level_collection_and_storage_all.py)
- **Grounding:** [Three collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Tenant isolation](tenant-isolation.md), [E14-12 raw observations](../architecture/contracts/e14-12-raw-observations.md), [E14-14 retention policy](../architecture/contracts/e14-14-retention-policy.md), [Observation envelope v1](../../schemas/observations/v1.json), [BOINC host contract](../planning/e04/host.md), [Folding@home telemetry](../planning/e05/telemetry.md), [Folding@home lineage](../planning/e05/lineage.md)

## 1. Principles

1. **Deny-by-default field allowlist.** Every collected, stored, or projected field declares an explicit `purpose`, `sensitivity` classification, `destination`, and `retention_class`. Any undeclared or unknown field cannot silently flow through: it is rejected with an explicit reason (`unknown_field_not_allowlisted` or a specific `prohibited_*` code).
2. **Raw source lineage stays inside `user_data`.** Permitted raw source lineage (`source_id`, `source_record_id`, `device_id` UUID, `observation_id`, `tenant_id`, separate `observed_at` and `ingested_at` timestamps, `collector_version`, `schema_version`, `raw_digest`, optional encrypted `raw_value`, `normalized_value`, `catalog_id`, `match_confidence`, and `quality`) is preserved in `user_data`. Unverified claims remain explicitly marked `unverified: true`.
3. **Adapter-scoped field classification (`UAD-E16-WP06-T01-ST01`).** Each passive adapter (`boinc`, `foldingathome`) maintains an independent allowlist of required and optional fields and rejects prohibited identifiers (`host_cpid`, `cpid`, `passkey`, `auth_token`, `username`, `user_name`, `donor`, `donor_name`, `account_id`, `email`, `unit_serial`, `serial_number`, `hostname`, `domain_name`, `ip_addr`, `mac_address`). Fabricated records with duplicate product or host names and differing `source_id` values keep independent source lineage without collapsing provenance.
4. **Catalog projection gate (`UAD-E16-WP06-T01-ST02`).** Projections into `hardware_catalog` (product and revision facts) and `software_catalog` (product, edition, version, platform, and license facts) admit only declared catalog fields and contain zero tenant identifiers (`tenant_id`), unit serials (`unit_serial`, `serial_number`), device UUIDs (`device_id`, `device_uuid`), user names, host network details, or raw payloads.
5. **Passive-only discovery boundary.** Collection allowlists cover read-only observation fields only. Compute workload execution requires a separate explicit opt-in and separate credentials.

## 2. Classification taxonomy

- **Sensitivity classes:**
  - `public_catalog`: Sanitized product, revision, package, and license facts safe for shared `hardware_catalog` and `software_catalog`.
  - `tenant_pseudonymous`: Tenant-scoped device UUIDs and normalized host/capacity observations kept strictly inside `user_data`.
  - `tenant_lineage`: Source attribution identifiers, timestamps, schema/collector versions, and catalog match metadata kept inside `user_data`.
  - `tenant_restricted`: Encrypted permitted raw observation payloads and SHA-256 digests protected by `user_data` RLS and grant checks.
  - `prohibited_uncollected`: PII, credentials, tracking IDs, unit serials, and unneeded host network details that must never be promoted or collected under default passive discovery.
- **Retention classes** (aligned with `database/retention/retention_policy.py`):
  - `raw_data`: Permitted raw source lineage and sealed payloads in `user_data` (TTL or consent-revocation governed).
  - `projected_history`: Normalized tenant/device observations in `user_data` (TTL or consent-revocation governed).
  - `audit_logs`: Payload-free audit records of collection/rejection decisions.
  - `platform_backups`: Encrypted archive metadata and deletion reconciliation records.
  - `catalog_curated`: Shared non-personal product/revision/release catalog definitions in `hardware_catalog` and `software_catalog`.

## 3. Normative field allowlist (`UAD-E16-WP06-T01`)

<!-- BEGIN field-allowlist -->
| Field | Scope | Requirement | Purpose | Sensitivity | Destination | Retention Class |
| --- | --- | --- | --- | --- | --- | --- |
| tenant_id | envelope | required | Row-level tenant isolation scope for user_data storage | tenant_pseudonymous | user_data | projected_history |
| device_id | envelope | required | Platform-generated pseudonymous device UUID binding observations within user_data | tenant_pseudonymous | user_data | projected_history |
| observation_id | envelope | required | Unique observation identifier for idempotency and audit lineage | tenant_lineage | user_data | projected_history |
| source_id | envelope | required | UUID identifying the independent discovery adapter source | tenant_lineage | user_data | raw_data |
| source_record_id | envelope | required | Adapter-scoped record identifier preserving multi-source provenance | tenant_lineage | user_data | raw_data |
| observed_at | envelope | required | UTC timestamp when the source observed the state | tenant_lineage | user_data | raw_data |
| ingested_at | envelope | required | UTC timestamp when the ingestion boundary accepted the envelope | tenant_lineage | user_data | raw_data |
| collector_version | envelope | required | Version of the passive collector adapter that emitted the observation | tenant_lineage | user_data | raw_data |
| schema_version | envelope | required | Version of the observation envelope contract | tenant_lineage | user_data | raw_data |
| raw_digest | envelope | required | SHA-256 digest of the sealed permitted raw source payload | tenant_restricted | user_data | raw_data |
| raw_value | envelope | optional | Encrypted permitted raw source payload stored in user_data raw store | tenant_restricted | user_data | raw_data |
| normalized_value | envelope | required | Typed unverified hardware and software claims derived from permitted inputs | tenant_pseudonymous | user_data | projected_history |
| catalog_id | envelope | optional | Resolved hardware_catalog or software_catalog UUID or null when unresolved | tenant_lineage | user_data | projected_history |
| match_confidence | envelope | optional | Normalized catalog match confidence score or null when unresolved | tenant_lineage | user_data | projected_history |
| quality | envelope | optional | Explicit completeness state (observed, partial, unknown, conflicting) and reasons | tenant_lineage | user_data | projected_history |
| os_name | boinc | required | Reported operating system name from passive BOINC get_host_info | tenant_pseudonymous | user_data | projected_history |
| os_version | boinc | optional | Reported operating system version from passive BOINC get_host_info | tenant_pseudonymous | user_data | projected_history |
| p_vendor | boinc | required | Reported CPU vendor string for hardware normalization | tenant_pseudonymous | user_data | projected_history |
| p_model | boinc | required | Reported CPU model string for hardware normalization | tenant_pseudonymous | user_data | projected_history |
| p_features | boinc | optional | Reported CPU instruction set flags | tenant_pseudonymous | user_data | projected_history |
| p_ncpus | boinc | required | Reported logical processor count | tenant_pseudonymous | user_data | projected_history |
| p_fpops | boinc | optional | Passive pre-existing floating-point benchmark claim | tenant_pseudonymous | user_data | projected_history |
| p_iops | boinc | optional | Passive pre-existing integer benchmark claim | tenant_pseudonymous | user_data | projected_history |
| p_calculated | boinc | optional | Unix timestamp when BOINC last computed host benchmarks | tenant_lineage | user_data | projected_history |
| m_nbytes | boinc | optional | Reported physical memory capacity in bytes | tenant_pseudonymous | user_data | projected_history |
| d_total | boinc | optional | Reported total disk capacity in bytes | tenant_pseudonymous | user_data | projected_history |
| coprocs | boinc | optional | Sanitized coprocessor/GPU capability summary without unit UUIDs | tenant_pseudonymous | user_data | projected_history |
| info.version | foldingathome | required | Bastet client version required to verify passive v8.5 contract | tenant_lineage | user_data | raw_data |
| info.cpus | foldingathome | required | Reported logical CPU count from passive Bastet state snapshot | tenant_pseudonymous | user_data | projected_history |
| info.gpus | foldingathome | optional | Sanitized GPU vendor, model, compute capability, and VRAM claims | tenant_pseudonymous | user_data | projected_history |
| info.os | foldingathome | optional | Reported operating system platform family | tenant_pseudonymous | user_data | projected_history |
| info.arch | foldingathome | optional | Reported CPU architecture string | tenant_pseudonymous | user_data | projected_history |
| connected | foldingathome | optional | Explicit client connection disposition without starting workloads | tenant_pseudonymous | user_data | projected_history |
| paused | foldingathome | optional | Explicit client paused disposition without mutating slots | tenant_pseudonymous | user_data | projected_history |
| units_summary | foldingathome | optional | Aggregated unit state counts without project, core, or assignment details | tenant_pseudonymous | user_data | projected_history |
| catalog_id | hardware_catalog | projected | Stable product/revision UUID in hardware_catalog | public_catalog | hardware_catalog | catalog_curated |
| manufacturer | hardware_catalog | projected | Hardware manufacturer name | public_catalog | hardware_catalog | catalog_curated |
| product_family | hardware_catalog | projected | Hardware product family | public_catalog | hardware_catalog | catalog_curated |
| model | hardware_catalog | projected | Hardware product model name | public_catalog | hardware_catalog | catalog_curated |
| sku | hardware_catalog | projected | Manufacturer SKU identifier | public_catalog | hardware_catalog | catalog_curated |
| generation | hardware_catalog | projected | Hardware product generation | public_catalog | hardware_catalog | catalog_curated |
| revision | hardware_catalog | projected | Evidenced hardware revision or explicit unknown | public_catalog | hardware_catalog | catalog_curated |
| pci_vendor_id | hardware_catalog | projected | Namespaced PCI vendor identifier | public_catalog | hardware_catalog | catalog_curated |
| pci_device_id | hardware_catalog | projected | Namespaced PCI device product identifier | public_catalog | hardware_catalog | catalog_curated |
| usb_vendor_id | hardware_catalog | projected | Namespaced USB vendor identifier | public_catalog | hardware_catalog | catalog_curated |
| usb_product_id | hardware_catalog | projected | Namespaced USB product identifier | public_catalog | hardware_catalog | catalog_curated |
| smbios_product_name | hardware_catalog | projected | Product-level SMBIOS model string (excluding unit serial/UUID) | public_catalog | hardware_catalog | catalog_curated |
| specifications | hardware_catalog | projected | Product-level CPU/GPU/memory/storage technical specifications | public_catalog | hardware_catalog | catalog_curated |
| source_references | hardware_catalog | projected | Sanitized product provenance citations without tenant or unit tokens | public_catalog | hardware_catalog | catalog_curated |
| verification_state | hardware_catalog | projected | Explicit verification state (unverified, verified, disputed) | public_catalog | hardware_catalog | catalog_curated |
| catalog_id | software_catalog | projected | Stable software definition UUID in software_catalog | public_catalog | software_catalog | catalog_curated |
| publisher | software_catalog | projected | Software publisher or upstream project name | public_catalog | software_catalog | catalog_curated |
| product | software_catalog | projected | Software product name | public_catalog | software_catalog | catalog_curated |
| product_family | software_catalog | projected | Software family grouping | public_catalog | software_catalog | catalog_curated |
| edition | software_catalog | projected | Software product edition variant | public_catalog | software_catalog | catalog_curated |
| release | software_catalog | projected | Published release identifier | public_catalog | software_catalog | catalog_curated |
| version | software_catalog | projected | Ecosystem-preserved software version string | public_catalog | software_catalog | catalog_curated |
| build | software_catalog | projected | Published build metadata | public_catalog | software_catalog | catalog_curated |
| architecture | software_catalog | projected | Target CPU architecture compatibility | public_catalog | software_catalog | catalog_curated |
| platform_compatibility | software_catalog | projected | Supported OS and runtime platforms | public_catalog | software_catalog | catalog_curated |
| package_identifier | software_catalog | projected | Canonical PURL or package manager identifier | public_catalog | software_catalog | catalog_curated |
| spdx_license | software_catalog | projected | SPDX license expression or explicit unknown | public_catalog | software_catalog | catalog_curated |
| source_references | software_catalog | projected | Sanitized software provenance citations without tenant or installation tokens | public_catalog | software_catalog | catalog_curated |
| verification_state | software_catalog | projected | Explicit verification state (unverified, verified, disputed) | public_catalog | software_catalog | catalog_curated |
<!-- END field-allowlist -->

## 4. Explicitly prohibited and catalog-omitted fields (`UAD-E16-WP06-T01-ST01`, `ST02`)

<!-- BEGIN prohibited-fields -->
| Field | Scope | Reason | Sensitivity | Destination | Retention Class |
| --- | --- | --- | --- | --- | --- |
| username | all_adapters_and_catalogs | prohibited_pii_identifier | prohibited_uncollected | rejected | audit_logs |
| user_name | all_adapters_and_catalogs | prohibited_pii_identifier | prohibited_uncollected | rejected | audit_logs |
| donor | foldingathome_and_catalogs | prohibited_pii_identifier | prohibited_uncollected | rejected | audit_logs |
| donor_name | foldingathome_and_catalogs | prohibited_pii_identifier | prohibited_uncollected | rejected | audit_logs |
| account_id | all_adapters_and_catalogs | prohibited_pii_identifier | prohibited_uncollected | rejected | audit_logs |
| email | all_adapters_and_catalogs | prohibited_pii_identifier | prohibited_uncollected | rejected | audit_logs |
| unit_serial | all_adapters_and_catalogs | prohibited_unit_serial | prohibited_uncollected | rejected | audit_logs |
| serial_number | all_adapters_and_catalogs | prohibited_unit_serial | prohibited_uncollected | rejected | audit_logs |
| host_cpid | boinc_and_catalogs | prohibited_credential_or_tracking_id | prohibited_uncollected | rejected | audit_logs |
| cpid | all_adapters_and_catalogs | prohibited_credential_or_tracking_id | prohibited_uncollected | rejected | audit_logs |
| passkey | foldingathome_and_catalogs | prohibited_credential_or_tracking_id | prohibited_uncollected | rejected | audit_logs |
| auth_token | all_adapters_and_catalogs | prohibited_credential_or_tracking_id | prohibited_uncollected | rejected | audit_logs |
| hostname | all_adapters_and_catalogs | prohibited_host_network_detail | prohibited_uncollected | rejected | audit_logs |
| domain_name | boinc_and_catalogs | prohibited_host_network_detail | prohibited_uncollected | rejected | audit_logs |
| ip_addr | boinc_and_catalogs | prohibited_host_network_detail | prohibited_uncollected | rejected | audit_logs |
| mac_address | all_adapters_and_catalogs | prohibited_host_network_detail | prohibited_uncollected | rejected | audit_logs |
| device_id | catalog_only | prohibited_unit_or_tenant_field_in_catalog | tenant_pseudonymous | user_data | projected_history |
| device_uuid | catalog_only | prohibited_unit_or_tenant_field_in_catalog | tenant_pseudonymous | user_data | projected_history |
| tenant_id | catalog_only | prohibited_unit_or_tenant_field_in_catalog | tenant_pseudonymous | user_data | projected_history |
| observation_id | catalog_only | prohibited_unit_or_tenant_field_in_catalog | tenant_lineage | user_data | projected_history |
| raw_value | catalog_only | prohibited_unit_or_tenant_field_in_catalog | tenant_restricted | user_data | raw_data |
<!-- END prohibited-fields -->

## 5. Doc-sync guarantee

The marker-delimited tables in §3 and §4 are normative. `test_e16_wp06_publish_a_field_level_collection_and_storage_all.py` parses both tables and asserts exact 1-to-1 equality with `tests/fixtures/security/minimization.json`, preventing documentation and policy drift.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp06_st01_classify_source_fields.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check 1c6eba208ef7a62c03b391759d035cb3876d229a...HEAD
python3 -B /tmp/uad-preflight-audit.py /Users/adalsteinnhelgason/Projects/uad-pr-wt/b200b-1225 1c6eba208ef7a62c03b391759d035cb3876d229a
```

## 7. Source field classification by adapter (`UAD-E16-WP06-T01-ST01`)

- **Sub-issue:** [#1225](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1225) (`UAD-E16-WP06-T01-ST01`: Classify source fields)
- **Fixture block:** `source_field_classification` in [`tests/fixtures/security/minimization.json`](../../tests/fixtures/security/minimization.json)
- **ST01 contract test suite:** [`tests/contracts/test_e16_wp06_st01_classify_source_fields.py`](../../tests/contracts/test_e16_wp06_st01_classify_source_fields.py)

### 7.1 Required, optional, and prohibited inputs by adapter

Each passive discovery adapter enforces a deny-by-default classification boundary over incoming source payloads before writing to `user_data`:

- **Required adapter fields** must be present; omitting any required field fails closed (`decision: rejected`, `reason: missing_required_field`).
- **Optional adapter fields** may be omitted without failing ingestion; when present, they pass into `normalized_value.claims` under `unverified: true` and `compute_participation: false`.
- **Prohibited inputs** (PII, unit serials, credentials/tracking IDs, and host network details) are never admitted into `normalized_value.claims` or `raw_digest` and are rejected with an explicit `prohibited_*` reason (`audit_logs` retention class).
- **Unknown or cross-adapter fields** are never passed through silently; they are rejected with `unknown_field_not_allowlisted`.

The summary table below mirrors `source_field_classification.adapters` in `tests/fixtures/security/minimization.json`:

<!-- BEGIN adapter-classification-summary -->
| Adapter | Required Fields | Optional Fields | Prohibited Fields | Lineage Envelope Fields |
| --- | --- | --- | --- | --- |
| boinc | os_name, p_vendor, p_model, p_ncpus | os_version, p_features, p_fpops, p_iops, p_calculated, m_nbytes, d_total, coprocs | username, user_name, account_id, email, unit_serial, serial_number, host_cpid, cpid, auth_token, hostname, domain_name, ip_addr, mac_address | tenant_id, device_id, observation_id, source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_digest, normalized_value |
| foldingathome | info.version, info.cpus | info.gpus, info.os, info.arch, connected, paused, units_summary | username, user_name, donor, donor_name, account_id, email, unit_serial, serial_number, cpid, passkey, auth_token, hostname, mac_address | tenant_id, device_id, observation_id, source_id, source_record_id, observed_at, ingested_at, collector_version, schema_version, raw_digest, normalized_value |
<!-- END adapter-classification-summary -->

### 7.2 Source lineage retention and duplicate-name disambiguation

- Both `boinc` and `foldingathome` records preserve full envelope source lineage (`tenant_id`, `device_id`, `observation_id`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, and `raw_digest` computed solely over approved claims) inside `user_data` while stripping unnecessary identifiers (`host_cpid`, `cpid`, `passkey`, `auth_token`, `donor`, `donor_name`, `username`, `user_name`, `account_id`, `email`, `unit_serial`, `serial_number`, `hostname`, `domain_name`, `ip_addr`, `mac_address`).
- Fabricated records carrying duplicate product or host names (`p_model`, `info.gpus[*].description`) across differing `source_id` values—whether across adapters (`boinc` vs `foldingathome`) or across independent sources within the same adapter—retain distinct `source_id`, `source_record_id`, `observation_id`, and `raw_digest` provenance without collapsing lineage or leaking stripped identifiers.
- Passive discovery claims remain explicitly `unverified: true` with `compute_participation: false`; shared `hardware_catalog` and `software_catalog` tables remain isolated from unit-specific `user_data` records.
