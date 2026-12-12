# Catalog Update and Correction Playbook

- **Issue:** [UAD-E20-WP17-T01 (#1520)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1520) · subtasks [#1527](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1527) (`ST01`), [#1528](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1528) (`ST02`)
- **Parent:** [UAD-E20-WP17 (#1515)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1515)
- **Owner:** `RELEASE_MANAGER`
- **Decision ID:** `e20-wp17-synthetic-catalog-maintenance-001`
- **Overall decision:** `synthetic_catalog_maintenance_verified_no_operational_approval`
- **Architecture & Contracts:** [docs/architecture/three-collections.md](../architecture/three-collections.md) · [database/catalog/updates/catalog_updates.sql](../../database/catalog/updates/catalog_updates.sql)
- **Receipt fixture:** [tests/fixtures/release/e20-wp17/receipt.json](../../tests/fixtures/release/e20-wp17/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp17_and_verify_catalog_update_and_correction_playboo.py](../../tests/contracts/e20_wp17_and_verify_catalog_update_and_correction_playboo.py) · [tests/contracts/test_e20_wp17_and_verify_catalog_update_and_correction_playboo.py](../../tests/contracts/test_e20_wp17_and_verify_catalog_update_and_correction_playboo.py)

> [!IMPORTANT]
> This playbook and `tests/fixtures/release/e20-wp17/receipt.json` use **disposable synthetic evidence only**.
> Passing the synthetic controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_approval_allowed: false`, `passive_discovery_only: true`, `compute_opt_in_required: true`).

## 1. Evidence Format & Disposition States

Every check in `tests/fixtures/release/e20-wp17/receipt.json` carries both `expected_disposition` and `actual_disposition` from a closed four-state vocabulary. An `observed_pass` is never inferred from `not_run` or `not_supported`, any unknown disposition fails closed (`UNKNOWN_DISPOSITION_REJECTED`), and any negative control that fails to block invalidates the entire receipt (`NEGATIVE_CONTROL_FAILED_RECEIPT_BLOCKED`).

| Disposition | Meaning | Receipt & Gate Effect |
| --- | --- | --- |
| `observed_pass` | Control executed offline against disposable synthetic inputs with verified lineage, isolation, and retained evidence | Required for every positive control |
| `expected_fail_blocked` | Negative control executed and verified to fail closed before mutating catalog state or leaking unit data | Required for every negative control; a failed negative control blocks the receipt |
| `not_run` | Check deferred or unexecuted in this offline synthetic phase (for example live PostgreSQL execution when `UAD_TEST_PG_DSN` is unset) | Must appear in `non_covered_cases`; blocks operational approval |
| `not_supported` | Live environment, telemetry source, or capability explicitly out of scope for this release | Must appear in `non_covered_cases`; rejected fail-closed if submitted |

## 2. Version & Pinned Input Digests

- **Product version (`version`):** `0.1.0-alpha.0+synthetic`
- **Source repository:** `universal-asset-discovery`
- **Pinned source commit SHA:** `a8670653460f94a238f664c3ff9d0011374899d5`

| Pinned input path | SHA-256 digest |
| --- | --- |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| `database/catalog/updates/catalog_updates.sql` | `sha256:70c91069821838846a1c88b326ccd9d1d0487f616838d75263653f612194ec0c` |
| `database/catalog/updates/fixtures/update-cases.json` | `sha256:f257090f5dc1e647df550460f77a7918d463d73b7036545b53ecfd89cd50008c` |
| `packages/uad_hardware_catalog_corrections/e08_wp25_catalog_corrections.py` | `sha256:3a56535795fed23c0fb03e1c3193d4c792b547231795f1126ff55084245f2bc2` |
| `packages/uad_software_aliases/software_aliases.py` | `sha256:efd4c671014194ee8f2cf0f44703c81e5bcc1739b9cc494112603c881ef54baa` |
| `packages/uad_lifecycle/lifecycle.py` | `sha256:248ef93a596b9a503dbd2706e58bd085e9fcae755bba137f29285cb9919a4df8` |
| `packages/uad_catalog_resolution/catalog_identity_resolution.py` | `sha256:4f249055ff31f0ba02a3bb0feaff50305f7f07540a0b30193fb7c897d6d13d9b` |
| `schemas/hardware-catalog/hardware-aliases/hardware-aliases.schema.json` | `sha256:ee0a0c554d4e5e6eed752ca89a06266df378250a00e1ba4d5134793a646c4b5c` |
| `schemas/software-catalog/lifecycle-information/lifecycle-information.schema.json` | `sha256:9375140cd6d94c61a41747f7b22b95aeafa4d9d96760aafd8c8172b8e564c524` |
| `schemas/software-catalog/licensing-metadata/licensing-metadata.schema.json` | `sha256:6206b5f647ffd8ae88cc89925aed8e9188181b11615fcb0e70ea88d62431d316` |

Verified evaluator hash pinned in `receipt.json`:
- `tests/contracts/e20_wp17_and_verify_catalog_update_and_correction_playboo.py`: `sha256:716bf0dea90fd5e9d7f44afad70ab49fa30372e4392b8ac48091831f8e068767`

## 3. Architectural Boundaries & Three-Collection Isolation

1. **PostgreSQL Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - `hardware_catalog` and `software_catalog` store product, version, revision, alias, lifecycle, and licensing claims only.
   - Unit-specific device records, tenant IDs, installations, raw observation payloads, and unit serial numbers remain strictly confined to `user_data`. Any catalog operation containing `serial_number`, `unit_serial`, `physical_serial`, `device_uuid`, `tenant_id`, `installation_id`, `raw_payload`, `raw_value`, or non-PCI `device_id` at any depth fails closed (`block_forbidden_unit_or_tenant_data`).
2. **Resolvable Observed References & Original Evidence Retention:**
   - Catalog revisions, supersessions, alias conflicts, and lifecycle deprecations never delete or overwrite `original_evidence` (`source_id`, `source_record_id`, `evidence_checksum`, `product`, `product_version`, `recorded_at`).
   - Existing `user_data` observations pointing to prior or deprecated `subject_id` values remain resolvable read-only across revision and supersession chains.
3. **Explicit Unverified Fields & Passive Discovery:**
   - Unverified attributes stay listed explicitly in `unverified_fields` and `verification_state`.
   - Passive discovery remains unchanged (`passive_discovery_only: true`, `compute_opt_in_required: true`).

## 4. Catalog Update, Alias, Lifecycle & Licensing Controls

1. **Reviewed Product-Version Revisions & Steward Rollback (`hardware_catalog` and `software_catalog`):**
   - Every revision requires a distinct `proposer` and `reviewer` (`proposer != reviewer`), `verification_state == "verified"`, `rights_basis in {"cleared", "synthetic"}`, a valid `sha256:<64 hex>` `evidence_checksum`, and an exact optimistic concurrency match (`expected_version == version_seq`).
   - Unreviewed, self-approved, unverified, or stale-version revisions fail closed (`block_unreviewed_or_stale_revision`).
   - Steward rollback (`actor_role == "catalog_steward"`) appends a restorative revision (`rollback_restoration`) preserving all before/after snapshots and `original_evidence`.
2. **Versioned Aliases & Conflict Handling:**
   - Versioned aliases record `raw_alias`, `normalized_alias`, `scope`, `product_version`, `claim_origin`, `source_id`, `effective_from`, and `effective_until`.
   - Expired aliases (`as_of >= effective_until`) remain in history but are excluded from active matches.
   - When multiple distinct products share a normalized alias in the same scope and version window, lookup returns `conflict: true` with all candidates and their retained `original_evidence` (`alias_conflict_candidates_preserved`). Attempting to force-merge conflicting aliases fails closed (`block_alias_conflict_auto_merge`).
3. **Lifecycle Controls & Deprecated Entries:**
   - Lifecycle transitions (`active`, `maintained`, `prerelease`, `deprecated`, `archived`, `yanked`, `restored`, `unknown`) are append-only with `claim_origin`, `source_id`, and `as_of`.
   - Deprecating or archiving an entry marks `lifecycle_status` (`deprecated_entry_retained`) without synthesizing an EOL date (`eol_inferred: false`), keeping original product/version evidence intact and keeping historical `user_data` observed references resolvable.
4. **Licensing Claims & Unknown Licensing Hold:**
   - Declared license claims (`declared`, `missing`, `unknown`, `custom`, `marketing_label_only`) remain separate from `concluded_review` and `redistribution_decision` (`held`, `approved`, `denied`).
   - Unknown, missing, custom, or marketing-label-only licenses initialize to `redistribution_decision: "held"` even when `public_access: true` (`unknown_licensing_held_evidence_retained`). Attempting to approve redistribution without a concluded SPDX review fails closed (`block_unknown_license_approval`) while retaining `claim_text_ref`, `source_revision`, and original product/version evidence.

## 5. Recorded Synthetic Control Outcomes

| Control ID | Kind | Expected | Actual | Observed Decision |
| --- | --- | --- | --- | --- |
| `pos-hw-sw-reviewed-revision-lineage` | `positive` | `observed_pass` | `observed_pass` | `verified_dual_catalog_lineage_and_rollback` |
| `pos-versioned-alias-conflict-preserved` | `positive` | `observed_pass` | `observed_pass` | `alias_conflict_candidates_preserved` |
| `pos-deprecated-entry-resolvable-evidence-retained` | `positive` | `observed_pass` | `observed_pass` | `deprecated_entry_resolvable_evidence_retained` |
| `pos-unknown-licensing-held-evidence-retained` | `positive` | `observed_pass` | `observed_pass` | `unknown_licensing_held_evidence_retained` |
| `neg-catalog-unit-serial-or-tenant-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_forbidden_unit_or_tenant_data` |
| `neg-unreviewed-or-stale-revision-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unreviewed_or_stale_revision` |
| `neg-alias-conflict-auto-merge-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_alias_conflict_auto_merge` |
| `neg-unknown-license-auto-approval-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unknown_license_approval` |
| `neg-unknown-disposition-or-approval-claim-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unknown_disposition` |
| `live-postgres-catalog-staging-replay` | `deferred_live` | `not_run` | `not_run` | `not_run_offline_postgres_unset` |
| `live-prod-catalog-promotion` | `out_of_scope` | `not_supported` | `not_supported` | `block_out_of_scope_live_environment` |

## 6. Explicit Non-Covered Cases

- `live-postgres-catalog-staging-replay`: Executing `database/catalog/updates/catalog_updates.sql` against a live PostgreSQL 16+ container (`not_run` in offline CI when `UAD_TEST_PG_DSN` is unset; blocks operational approval).
- `live-prod-catalog-promotion`: Promoting live upstream vendor/registry catalog feeds or ingesting real tenant/device observations (`not_supported`; disposable synthetic fixtures only).
- Real unit serial numbers, live user inventory, and BOINC or Folding@home compute participation (`not_supported`; passive discovery only, requires separate opt-in).
