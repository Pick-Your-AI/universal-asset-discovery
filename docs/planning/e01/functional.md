# E01 Functional Requirements: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#223](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/223) (`UAD-E01-WP14-T01`)
- **Parent:** [#71](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/71) (`UAD-E01-WP14`)
- **Upstream Dependencies:** [personas](personas.md) (`#178`), [asset requirements](asset-requirements.md) (`#180`), [hardware requirements](hardware-requirements.md) (`#182`), [software requirements](software-requirements.md) (`#184`), [compute requirements](compute-requirements.md) (`#186`)
- **Architecture Grounding:** [three collections](../../architecture/three-collections.md), [ADR 0001](../../adrs/0001-separate-collections.md), [ADR 0002](../../adrs/0002-passive-source-contract.md), [ADR 0003](../../adrs/0003-open-decisions.md)
- **Test suite:** `docs/planning/e01/test_e01_specify_functional_requirements_inputs_expected.py`
- **Boundary:** synthetic inputs only. No live network, no real user or device telemetry, no tokens or secrets committed.

## 1. Purpose

Turn user and operator journeys into traceable functional acceptance across six lifecycle phases: **consent**, **inventory**, **normalization**, **catalog match**, **correction**, and **export**. Every phase defines explicit inputs, expected outputs for an end-to-end synthetic success path, a deterministic degraded flow, an accountable owner gate, and an explicit out-of-scope failure response.

## 2. Three-Collection and Trust Boundaries

1. **PostgreSQL schema separation.** `user_data`, `hardware_catalog`, and `software_catalog` remain independent schemas. Unit-specific records (device UUIDs, physical serials, raw observations, installations, consent, audit trails) stay strictly inside `user_data`.
2. **Lineage preservation.** Every observation carries the canonical envelope (`source_id`, `source_record_id`, `device_id` where applicable, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id` where matched, `match_confidence`, and data-quality metadata). Normalization, matching, and correction never destroy raw evidence.
3. **Explicit unverified and unknown fields.** Unreported, unsupported, contradictory, or unverified fields remain explicit (`unknown` with `unknown_reason`, or `unverified_revision`), never fabricated or coerced to zero.
4. **Passive discovery vs. compute participation.** Passive discovery performs read-only inventory (`workload_starts: 0`) and never launches workloads or benchmarks. Compute participation requires a separate explicit opt-in and action path.

## 3. Lifecycle Phase Contracts

<!-- BEGIN phases -->
| Phase | Req ID | Inputs | Expected Output (Success) | Degraded Flow | Owner Gate | Collections | Out-of-Scope Failure Response |
| --- | --- | --- | --- | --- | --- | --- | --- |
| consent | FR-CON-1 | tenant_id, device_id, actor_persona, source_id, purpose, consent_state, allowlisted_fields | Per-source consent recorded in `user_data` for `passive_inventory` with `compute_opt_in: false` and `workload_starts: 0` | Revoked, absent, or expired consent blocks only that source (`consent_revoked` / `consent_required`) while independently consented sources continue | device-owner / privacy-owner | user_data | `scope_excluded_compute_scheduling` |
| inventory | FR-INV-1 | tenant_id, device_id, source_id, platform, consent_state, source_access, last_success_age_seconds, freshness_seconds, op_log, raw_payload | Passive read-only collector emits canonical envelope in `user_data` with `discovery_state: present`, `evidence_type`, and raw lineage | `permission_denied` -> `inaccessible` (never `absent`); age > freshness -> `stale`; unsupported OS -> `unsupported`; conflicting reads -> `present_conflicting` | collector-platform / fleet-admin | user_data | `scope_excluded_passive_only` |
| normalization | FR-NRM-1 | source_id, source_record_id, raw_value, hardware_fields, software_fields, unit, raw_unit | Canonical units (`count`, `Hz`, `B`) or software install evidence produced in `user_data` with immutable `raw_value` and field evidence | Missing or unsupported fields stay `{status: "unknown", unknown_reason}` (never `0` or inferred); disagreements stay `contradictory`; raw evidence preserved | normalization-owner / platform | user_data | `scope_excluded_destructive_or_fabricated_normalization` |
| catalog_match | FR-MAT-1 | sanitized_attributes (PCI/USB/SMBIOS, vendor, model, revision, software aliases), stripped of unit keys | Resolves product ID in `hardware_catalog` or `software_catalog` and records `{catalog_id, relation, match_confidence}` on `user_data` | Unknown revision, ambiguous alias, or quarantined seed emits `{catalog_id: null, match_status: "unverified_revision" / "unmatched"}` without fabricating catalog entries | catalog-curator / privacy-owner | user_data, hardware_catalog, software_catalog | `scope_excluded_unit_in_catalog` |
| correction | FR-COR-1 | actor_persona, tenant_id, target_collection, target_record_id, correction_reason, evidence_ref, proposed_patch | Appends versioned, audited correction record while keeping original raw source payload and prior history immutable | Partial or disputed evidence records `{status: "pending_verification", conflict_preserved: true}` with both conflicting source facts retained | auditor / device-owner / catalog-curator | user_data, hardware_catalog, software_catalog | `scope_excluded_unauthorized_or_destructive_mutation` |
| export | FR-EXP-1 | actor_persona, tenant_id, target_tenant_id, requested_fields, deleted_device_ids, include_private_approved | Tenant-scoped export of public fields and catalog references with provenance metadata; zero deleted-device rows | Unapproved private fields excluded (`private_excluded_pending_owner_review`); tombstoned devices emit `[]` | privacy-owner / fleet-admin / auditor | user_data | `scope_excluded_unauthorized_export` |
<!-- END phases -->

## 4. Feature-to-Requirement Mapping and Out-of-Scope Responses

Every product feature maps deterministically to a Requirement ID and an explicit out-of-scope failure response when invoked outside its authorized boundary:

<!-- BEGIN feature_map -->
| Feature | Phase | Req ID | Out-of-Scope Failure Response | Boundary Rule |
| --- | --- | --- | --- | --- |
| per-source-passive-consent | consent | FR-CON-1 | `scope_excluded_compute_scheduling` | Passive discovery consent never authorizes compute scheduling or workload attachment |
| separate-compute-opt-in-gate | consent | FR-CON-2 | `scope_excluded_unconsented_compute` | Compute participation requires separate recorded informed consent and resource ceiling |
| passive-inventory-collection | inventory | FR-INV-1 | `scope_excluded_passive_only` | Only read-only inventory ops allowed; benchmarks, remote exec, and write commands refuse |
| discovery-state-resolution | inventory | FR-INV-2 | `scope_excluded_collapsed_inaccessible` | Inaccessible, stale, or conflicting sources never collapse into `absent` |
| canonical-unit-normalization | normalization | FR-NRM-1 | `scope_excluded_destructive_or_fabricated_normalization` | Normalization uses canonical units (`count`, `Hz`, `B`) and never deletes `raw_value` |
| explicit-unknown-preservation | normalization | FR-NRM-2 | `scope_excluded_fabricated_field` | Missing or unverified fields stay explicit `unknown` with `unknown_reason`, never `0` |
| catalog-product-resolution | catalog_match | FR-MAT-1 | `scope_excluded_unit_in_catalog` | Catalog writers receive sanitized product descriptors only; unit IDs and serials refuse |
| unverified-revision-quarantine | catalog_match | FR-MAT-2 | `scope_excluded_fabricated_revision` | Unverified hardware revisions and unverified software licenses remain unmerged/explicit |
| versioned-correction-audit | correction | FR-COR-1 | `scope_excluded_unauthorized_or_destructive_mutation` | Corrections append versioned resolutions; `auditor` and `non-member` never mutate |
| conflict-lineage-retention | correction | FR-COR-2 | `scope_excluded_raw_fact_overwrite` | Conflicting source observations remain immutable alongside versioned resolution records |
| tenant-scoped-public-export | export | FR-EXP-1 | `scope_excluded_unauthorized_export` | Exports fail closed on missing/cross-tenant context and refuse `catalog-curator` and `non-member` |
| tombstone-deletion-exclusion | export | FR-EXP-2 | `scope_excluded_deleted_record_export` | Deleted/revoked devices carry a tombstone and export zero records |
<!-- END feature_map -->

## 5. End-to-End Synthetic Success Flow (All Six Phases)

A single synthetic journey (`SYNTH-E2E-SUCCESS`) traverses all six phases in order:

1. **Consent (`FR-CON-1`):** `device-owner` in `synthetic-tenant-01` grants `passive_inventory` consent for `synthetic-device-01` on source `osquery` with allowlisted fields (`cpu_model`, `os_name`, `gpu_model`, `memory_bytes`). `compute_opt_in` remains `false`; `workload_starts` is `0`.
2. **Inventory (`FR-INV-1`):** Read-only collector executes `get_host_info` and `get_installed_packages` (`last_success_age_seconds: 120`, within `3600` s freshness), producing a canonical `user_data` envelope with `discovery_state: "present"`, `evidence_type: "observed"`, and immutable `raw_value`.
3. **Normalization (`FR-NRM-1`):** `memory.total` (`32 GiB`) normalizes to `34359738368` `B` with `raw: "32 GiB"` preserved; software install evidence (`vendor`, `product_name`, `version`, `edition`, `platform`, `package_manager`) stays in `user_data`.
4. **Catalog Match (`FR-MAT-1`):** Sanitized product attributes (`vendor`, `model`, `revision`) match `hardware_catalog` entry `hw-catalog-synthetic-01` (`match_confidence: 0.96`), storing only `catalog_id` and `match_confidence` back in `user_data`.
5. **Correction (`FR-COR-1`):** `catalog-curator` appends an audited alias/revision verification to `hardware_catalog` (`source_ref: "synthetic-datasheet-v1"`), or `fleet-admin` records an audited tenant note in `user_data`; raw observation payload stays untouched.
6. **Export (`FR-EXP-1`):** `fleet-admin` exports public fields (`cpu_model`, `os_name`, `gpu_model`, `memory_bytes`, `catalog_id`) for `synthetic-tenant-01` with provenance metadata; private fields (`account_id`, `serial_number`, `device_uuid`, `mac_address`) remain excluded.

## 6. Per-Phase Degraded Flows

Each phase handles degraded conditions deterministically without fabricating data, collapsing errors into absence, or leaking unit identifiers:

- **Consent (`FR-CON-1`):** `osquery` consent is `revoked` while `package_manager` consent remains `granted`. The `osquery` path halts with `disposition: "degraded"`, `outcome: "consent_revoked"`, `admitted_records: 0`; `package_manager` proceeds independently.
- **Inventory (`FR-INV-1`):** Collector hits `permission_denied` on SMBIOS or `last_success_age_seconds: 7200 > 3600`. The phase emits `discovery_state: "inaccessible"` or `"stale"` (never `"absent"`), preserving lineage and recording `degraded_reason`. Conflicting duplicate sources emit `present_conflicting`.
- **Normalization (`FR-NRM-1`):** BOINC-only payload omits `architecture` and `cpu.sockets`, or two sources disagree on `cpu.physical_cores`. Omitted fields normalize to `{status: "unknown", value: null, unknown_reason: "source_unsupported"}`; disagreed fields normalize to `{status: "unknown", value: null, unknown_reason: "contradictory"}`. Raw values remain intact.
- **Catalog Match (`FR-MAT-1`):** Sanitized device reports an unverified hardware revision (`rev-unverified-x`) or unrecognized alias. Matcher emits `{catalog_id: null, match_confidence: 0.0, match_status: "unverified_revision"}` without creating an unverified catalog row.
- **Correction (`FR-COR-1`):** Correction proposal lacks a verified primary source (`evidence_verified: false`). Gate stores `{status: "pending_verification", conflict_preserved: true}` and leaves the underlying raw facts unchanged.
- **Export (`FR-EXP-1`):** Export request asks for `["cpu_model", "serial_number"]` without legal owner approval, or targets a tombstoned device. Gate returns `disposition: "degraded"`, `exported_fields: ["cpu_model"]`, `excluded_fields: ["serial_number"]`, `reason: "private_excluded_pending_owner_review"` (and `exported_records: []` for deleted devices).

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check 090eaeb8053ed84dba156209c487e72aaae4d5c3...HEAD
python3 -B /tmp/uad-preflight-audit.py . 090eaeb8053ed84dba156209c487e72aaae4d5c3
```
