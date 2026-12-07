# Operational Incident Management & Tabletop Evidence Runbook

- **Issue:** [UAD-E20-WP14-T01 (#1481)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1481) · subtasks [#1511](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1511) (`ST01`), [#1512](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1512) (`ST02`)
- **Parent:** [UAD-E20-WP14 (#1464)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1464)
- **Owner:** `RELEASE_MANAGER`
- **Decision ID:** `e20-wp14-synthetic-incident-tabletop-001`
- **Overall decision:** `synthetic_incident_tabletop_verified_no_operational_approval`
- **Architecture & Upstream References:** [docs/architecture/three-collections.md](../architecture/three-collections.md) · [docs/security/incident-response.md](../security/incident-response.md) · [docs/security/consent.md](../security/consent.md) · [docs/security/retention.md](../security/retention.md) · [docs/release/rollback.md](./rollback.md) · [docs/release/monitoring.md](./monitoring.md)
- **Evidence receipt:** [tests/fixtures/release/e20-wp14/receipt.json](../../tests/fixtures/release/e20-wp14/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp14_and_verify_operational_incident_tabletop_evidenc.py](../../tests/contracts/e20_wp14_and_verify_operational_incident_tabletop_evidenc.py) · [tests/contracts/test_e20_wp14_and_verify_operational_incident_tabletop_evidenc.py](../../tests/contracts/test_e20_wp14_and_verify_operational_incident_tabletop_evidenc.py)

> [!IMPORTANT]
> This runbook and `tests/fixtures/release/e20-wp14/receipt.json` use **disposable synthetic evidence only**.
> Passing the synthetic tabletop controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_approval_allowed: false`, `passive_discovery_only: true`, `compute_opt_in_required: true`).
> Live traffic, real user/device telemetry, and unapproved destructive actions are strictly prohibited.

---

## 1. Evidence Format & Mutually Exclusive Dispositions

Every check in `tests/fixtures/release/e20-wp14/receipt.json` carries both `expected_disposition` and `actual_disposition` from four mutually exclusive states. An `observed_pass` is never inferred from `not_run`, `not_supported`, or missing entries, and any unknown disposition fails closed (`UNKNOWN_DISPOSITION_REJECTED`).

| Disposition | Meaning | Receipt & Gate Effect |
| --- | --- | --- |
| `observed_pass` | Tabletop control executed offline against disposable synthetic inputs with verified decision, explicit owners/timestamps, and stop criteria satisfied | Required for every positive tabletop control |
| `expected_fail_blocked` | Negative control executed and verified to fail closed before restore, recovery validation, or external communication | Required for every negative control; a failed negative control blocks the entire receipt |
| `not_run` | Check deferred or unexecuted in this offline synthetic phase (e.g., live pager on-call routing integration) | Must appear in `non_covered_cases`; blocks operational approval |
| `not_supported` | Production cluster, live traffic, real user/device telemetry, or operational sign-off out of scope | Must appear in `non_covered_cases`; rejected fail-closed if submitted |

---

## 2. Version & Pinned Input Digests

- **Product version (`version`):** `0.1.0-alpha.0+synthetic`
- **Source repository:** `universal-asset-discovery`
- **Pinned source commit SHA:** `a8670653460f94a238f664c3ff9d0011374899d5`
- **Environment:** `staging_disposable` / `local_lab_synthetic`

| Pinned input path | SHA-256 digest |
| --- | --- |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| `docs/security/incident-response.md` | `sha256:1db5b60af4fd9c9d3f5b831a14baa2dc3fc28e142d76a394a8a2d8336f84f2d8` |
| `docs/security/consent.md` | `sha256:3a836567028534e832c664696685b2a9c76f2825a0a90fea29f654275b1d0e58` |
| `docs/security/retention.md` | `sha256:085ecf1b09e15f8f7d43dc45f56ae08fb9ab0f3ad456dd29d258aa3e147288a8` |
| `docs/release/rollback.md` | `sha256:96d9b522b7dfae8cffc63fa069196fd85255fa601c4aacc534315c8d3f3963d7` |
| `docs/release/monitoring.md` | `sha256:ced3f46f2a7fd9af2048faa70895b4c6b3ec96568fb2a39cb1f553d7811efb73` |

Verified evaluator hash pinned in `receipt.json`:
- `tests/contracts/e20_wp14_and_verify_operational_incident_tabletop_evidenc.py`: `sha256:12b713e1ac4ba9ab242bec52ed65e3326957e1a4d1e2a47c0ddbe873b8d68745`

---

## 3. Architectural & Privacy Boundaries

1. **PostgreSQL Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Incident records, containment freezes, evidence custody references, tenant/device identifiers, and consent states live **strictly inside `user_data`**.
   - `hardware_catalog` and `software_catalog` remain isolated and unaffected across containment, backup, and restore operations.
2. **Source Payload Lineage & Explicit Unverified Fields:**
   - Every incident observation or restore target preserves `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `catalog_id`, and `match_confidence`.
   - Unconfirmed attributions or unmatched catalog hypotheses remain listed explicitly in `unverified_fields` and are never promoted silently.
3. **Passive Discovery & Compute Opt-In Separation:**
   - Containment pauses compute participation (`compute_opt_in: false`, `passive_discovery_only: true`).
   - Recovery and restore preserve `compute_opt_in: false`; compute workloads never resume without a separate valid opt-in grant in `user_data`.
4. **Zero Unredacted Secrets or Real Telemetry:**
   - All tabletop evidence, custody records, and communications decisions are synthetic, redacted, and contain zero live credentials, keys, or physical serial numbers.

---

## 4. Severity Levels & Response Role Matrix

Every release incident classifies into one of three canonical incident classes (`release_regression`, `data_loss`, `privacy_incident`) and four severity levels (`sev1_critical`, `sev2_high`, `sev3_medium`, `sev4_low`). Unknown incident classes or severities fail closed (`block_unknown_incident_or_severity`).

| Incident Class | Default Severity | Escalation Trigger | Containment Owner | Human Authorization Owner | Evidence Custody Owner | Communications Decision Owner | Recovery Validation Owner |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `release_regression` | `sev2_high` | `sev1_critical` on stale collector > `3600s` or DB restore required | `COLLECTOR_RUNTIME_ENGINEER` | `PLATFORM_OPERATOR` (independent from `RELEASE_MANAGER`) | `EVIDENCE_CUSTODIAN` | `RELEASE_MANAGER` (internal) / `SECURITY_DISCLOSURE_APPROVER` (external) | `RELEASE_MANAGER` / `BACKUP_AND_RECOVERY_OWNER` |
| `data_loss` | `sev1_critical` | Immediate `sev1_critical` | `DATABASE_ENGINEER` | `PLATFORM_OPERATOR` (independent from operator) | `EVIDENCE_CUSTODIAN` | `SECURITY_DISCLOSURE_APPROVER` | `BACKUP_AND_RECOVERY_OWNER` |
| `privacy_incident` | `sev1_critical` | Immediate `sev1_critical` | `SECURITY_ONCALL_RESPONDER` | `PLATFORM_SECURITY_LEAD` (independent from operator) | `EVIDENCE_CUSTODIAN` | `SECURITY_DISCLOSURE_APPROVER` | `PRIVACY_ENGINEER` |

### Severity SLA Targets

| Severity | Ack SLA (min) | Containment SLA (min) | Review Cadence (min) |
| --- | --- | --- | --- |
| `sev1_critical` | `15` | `30` | `60` |
| `sev2_high` | `30` | `60` | `240` |
| `sev3_medium` | `120` | `240` | `1440` |
| `sev4_low` | `480` | `1440` | `10080` |

### Mandatory Lifecycle Gate Ownership & Timestamps

Every tabletop record must carry `detected_at` (timezone-aware UTC ISO-8601) and explicit `owner` + timezone-aware UTC `timestamp` (`>= detected_at`) for all five mandatory gates:

1. **`containment`:** Explicit `owner` + UTC `timestamp`; freezes stale/broken ingest, isolates exports, and sets `compute_opt_in = false` before recovery validation.
2. **`human_authorization`:** Explicit `owner` + UTC `timestamp` (`<= recovery_validation.timestamp`); requires `approved: true` and `approver_role != operator_role` (zero self-approval) for restore, destructive reversal, data loss, or privacy actions.
3. **`evidence_custody`:** Explicit `owner` (`EVIDENCE_CUSTODIAN` or approved responder) + UTC `timestamp` (`<= recovery_validation.timestamp`), `collection: "user_data"`, and `artifact_digest` (`sha256:<64 hex>`).
4. **`communications_decision`:** Explicit `owner` + UTC `timestamp`, approved `channel`, `redacted_only: true`, zero sensitive identifiers on external channels, and `SECURITY_DISCLOSURE_APPROVER` sign-off (`disclosure_approved: true`) for any external/tenant-notice channel.
5. **`recovery_validation`:** Explicit `owner` + UTC `timestamp` confirming stop criteria, post-restore counter/schema reconciliation, and preserved three-schema boundaries.

---

## 5. Tabletop Decision Tree & Stop Criteria

```mermaid
flowchart TD
    S["Tabletop Incident Scenario"] --> G0{"Disposable env &<br/>zero live traffic?"}
    G0 -- "no" --> B0["block_out_of_scope (not_supported)"]
    G0 -- "yes" --> G1{"input_digests_verified?"}
    G1 -- "no" --> B1["block_invalid_input"]
    G1 -- "yes" --> G2{"incident_class & severity<br/>recognized?"}
    G2 -- "no" --> B2["block_unknown_incident_or_severity"]
    G2 -- "yes" --> G3{"user_data only, lineage,<br/>passive only, redacted?"}
    G3 -- "no" --> B3["block_architectural_or_privacy_violation"]
    G3 -- "yes" --> G4{"All 5 gates have valid<br/>owners & UTC timestamps?"}
    G4 -- "no" --> B4["block_incomplete_ownership_or_timestamps"]
    G4 -- "yes" --> G5{"Independent human<br/>authorization valid?"}
    G5 -- "no" --> B5["block_missing_human_authorization"]
    G5 -- "yes" --> G6{"Restore backup digest &<br/>reconciliation verified?"}
    G6 -- "no" --> B6["block_unverified_restore_evidence"]
    G6 -- "yes" --> G7{"Comms channel redacted &<br/>disclosure gate met?"}
    G7 -- "no" --> B7["block_unapproved_or_sensitive_communication"]
    G7 -- "yes" --> G8{"All stop_criteria<br/>satisfied?"}
    G8 -- "no" --> B8["block_stop_criteria_unmet"]
    G8 -- "yes" --> OK["observed_pass:<br/>contain_restore_and_verify_tabletop /<br/>contain_privacy_incident_tabletop /<br/>contain_and_rollback_regression_tabletop"]
```

### Stale Collector & Restore Tabletop Stop Criteria

For the synthetic stale collector (`staleness_seconds > 3600`) and backup-restore tabletop scenario:

1. **`no_live_traffic`:** Executed 100% offline against disposable SQLite staging artifacts (`staging_disposable` / `local_lab_synthetic`).
2. **`stale_collector_fenced`:** Stale collector ingest path halted by `COLLECTOR_RUNTIME_ENGINEER` before recovery.
3. **`compute_participation_paused`:** `compute_opt_in` remains `false` (`0` in SQLite `user_data_observations`) throughout containment and post-restore state.
4. **`backup_digest_verified`:** Disposable backup SHA-256 digest verified before any restore write; tampered backup fails closed (`block_unverified_restore_evidence`).
5. **`post_restore_reconciled`:** Post-restore row counters and schema versions across `user_data`, `hardware_catalog`, and `software_catalog` match pre-incident baseline, preserving `source_id`, `source_record_id`, `catalog_id: null`, `match_confidence: null`, and explicit `unverified_fields`.
6. **`zero_unredacted_secrets`:** Zero credentials, private keys, or physical serial numbers appear in evidence or communications.

---

## 6. Recorded Synthetic Tabletop Control Outcomes

| Control ID | Kind | Expected | Actual | Observed Decision |
| --- | --- | --- | --- | --- |
| `pos-stale-collector-and-restore-tabletop` | `positive` | `observed_pass` | `observed_pass` | `contain_restore_and_verify_tabletop` |
| `pos-privacy-exposure-containment-tabletop` | `positive` | `observed_pass` | `observed_pass` | `contain_privacy_incident_tabletop` |
| `pos-release-regression-containment-tabletop` | `positive` | `observed_pass` | `observed_pass` | `contain_and_rollback_regression_tabletop` |
| `neg-missing-human-authorization-blocks-restore` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_missing_human_authorization` |
| `neg-missing-custody-or-owner-timestamp-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_incomplete_ownership_or_timestamps` |
| `neg-unverified-backup-digest-blocks-restore` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unverified_restore_evidence` |
| `neg-unapproved-or-sensitive-comms-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unapproved_or_sensitive_communication` |
| `neg-architectural-boundary-violation-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_architectural_or_privacy_violation` |
| `neg-unknown-incident-class-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unknown_incident_or_severity` |
| `neg-stop-criteria-unmet-halts-recovery` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_stop_criteria_unmet` |
| `live-pager-oncall-routing-integration` | `deferred` | `not_run` | `not_run` | Deferred to M6 live operations integration (`non_covered_cases`) |
| `live-production-traffic-and-device-incident` | `out_of_scope` | `not_supported` | `not_supported` | Live traffic and real user/device data rejected (`non_covered_cases`) |

---

## 7. Explicit Non-Covered Cases

- `live-pager-oncall-routing-integration`: Live on-call paging webhook / external alerting routing (`not_run` in offline synthetic verification; blocks operational approval).
- `live-production-traffic-and-device-incident`: Live production traffic, real user accounts, or physical device telemetry (`not_supported` per architectural and work-item boundaries).
- Automated production failover or unapproved destructive database reversal (`not_supported`; independent human authorization required).
- Operational release sign-off (`operational_approval_granted: false`).
