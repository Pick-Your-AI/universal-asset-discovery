# Support Triage, Evidence Intake Checklist & Handover Runbook

- **Issue:** [UAD-E20-WP13-T01 (#1480)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1480) · subtasks [#1509](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1509) (`ST01`), [#1510](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1510) (`ST02`)
- **Parent:** [UAD-E20-WP13 (#1463)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1463)
- **Owner:** `RELEASE_MANAGER`
- **Decision ID:** `e20-wp13-synthetic-support-triage-001`
- **Overall decision:** `synthetic_support_triage_verified_no_operational_approval`
- **Architecture & Security:** [docs/architecture/three-collections.md](../architecture/three-collections.md) · [docs/security/consent.md](../security/consent.md) · [docs/security/retention.md](../security/retention.md) · [docs/security/incident-response.md](../security/incident-response.md)
- **Receipt fixture:** [tests/fixtures/release/e20-wp13/receipt.json](../../tests/fixtures/release/e20-wp13/receipt.json)
- **Evaluator & contract tests:** [tests/contracts/e20_wp13_and_verify_support_triage_and_intake_checklist.py](../../tests/contracts/e20_wp13_and_verify_support_triage_and_intake_checklist.py) · [tests/contracts/test_e20_wp13_and_verify_support_triage_and_intake_checklist.py](../../tests/contracts/test_e20_wp13_and_verify_support_triage_and_intake_checklist.py)
- **ST01 contract tests (`#1509`):** [tests/contracts/test_e20_wp13_st01_support_triage_and_intake_checklist.py](../../tests/contracts/test_e20_wp13_st01_support_triage_and_intake_checklist.py)

> [!IMPORTANT]
> This runbook and `tests/fixtures/release/e20-wp13/receipt.json` use **disposable synthetic evidence only**.
> Passing the synthetic controls **never grants operational approval** (`operational_approval_granted: false`, `implicit_approval_allowed: false`, `passive_discovery_only: true`, `compute_opt_in_required: true`).
> Support staff and automated intake pipelines must **never** request physical devices, live user telemetry, or credentials (`devices_or_credentials_requested: false`).

## 1. Evidence Format & Disposition States

Every check in `tests/fixtures/release/e20-wp13/receipt.json` carries both `expected_disposition` and `actual_disposition` drawn from four mutually exclusive states. An `observed_pass` is never inferred from `not_run`, `not_supported`, or missing entries, and any unknown disposition fails closed (`UNKNOWN_DISPOSITION_REJECTED`).

| Disposition | Meaning | Receipt & Gate Effect |
| --- | --- | --- |
| `observed_pass` | Control executed offline against disposable synthetic inputs with verified decision and ticket contract | Required for every positive control |
| `expected_fail_blocked` | Negative control executed and verified to fail closed before intake, handover, or defect escalation | Required for every negative control; a failed negative control blocks the entire receipt |
| `not_run` | Check deferred or unexecuted in this offline synthetic phase (e.g., live helpdesk SSO queue integration) | Must appear in `non_covered_cases`; blocks operational approval |
| `not_supported` | Environment, client cohort, or capability out of scope for this release (e.g., live user/device data or production endpoints) | Must appear in `non_covered_cases`; rejected fail-closed if submitted |

## 2. Version & Pinned Input Digests

- **Product version (`version`):** `0.1.0-alpha.0+synthetic`
- **Source repository:** `universal-asset-discovery`
- **Pinned source commit SHA:** `5c3d69bb62a4d3696a2342df8a4ce5b4431de7d2`

| Pinned input path | SHA-256 digest |
| --- | --- |
| `schemas/observations/v1.json` | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| `tests/fixtures/observations/dual-source.json` | `sha256:2c652692c4446eb7a79cf6760e07f4d3ab87e14adff575a43e92143ea48d4cf6` |
| `docs/architecture/three-collections.md` | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| `docs/security/consent.md` | `sha256:3a836567028534e832c664696685b2a9c76f2825a0a90fea29f654275b1d0e58` |
| `docs/security/retention.md` | `sha256:d2f4842e4ece49d21504977addff298830a9b06842afe980042b10f7ba567d5c` |
| `docs/security/incident-response.md` | `sha256:4afdf828b8f52f4273731ddf647cc32d4b1f700bb976168317f6722796590b59` |

Verified evaluator hash pinned in `receipt.json`:
- `tests/contracts/e20_wp13_and_verify_support_triage_and_intake_checklist.py`: `sha256:0807c03dcdad8a749278af24f60536cd45180f3aa4ed1797af288da9604dbe9d`

## 3. Architectural & Privacy Boundaries

1. **PostgreSQL Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`):**
   - Support incident tickets, unit-scoped diagnostics, device UUIDs, and consent grants reside **strictly inside `user_data`**.
   - Neither `hardware_catalog` nor `software_catalog` ever receives unit-specific ticket payloads, device UUIDs, or diagnostic excerpts.
2. **Source Payload Lineage & Explicit Unverified Fields:**
   - Every ticket preserves `lineage` (`source_id` UUID, `source_record_id`, `observed_at`, `ingested_at` with `observed_at <= ingested_at`, `schema_version`, `catalog_id`, `match_confidence`).
   - Any unverified hypothesis or unmatched catalog field remains listed explicitly in `unverified_fields` (with `catalog_id: null` and `match_confidence: null` when unmatched) and is never silently promoted to confirmed fact.
3. **Passive Discovery & Compute Opt-In Separation:**
   - Support diagnostics intake (`support_diagnostics_consent: "active"`) authorizes bounded redacted troubleshooting evidence only.
   - `passive_discovery_only` stays `true` and `compute_opt_in` stays `false`; support triage never enables BOINC or Folding@home compute participation.
4. **Zero Devices or Credentials Requested:**
   - Support playbooks and tickets enforce `requests_devices_or_credentials: false` and forbid requesting `raw_device_access`, `physical_device_shipment`, `live_credentials`, `api_token`, `gui_rpc_auth_secret`, `ssh_private_key`, `raw_serial_number`, or `unredacted_log_dump`.

## 4. Consent-Aware Intake & Incident Ticket Checklist

Every support ticket for a failed collector or install must pass all checklist items before triage or handover:

- [ ] **Consent active (`support_diagnostics_consent == "active"`):** Missing, pending, revoked, expired, or stale consent blocks intake (`block_missing_or_revoked_consent`).
- [ ] **Product & client versions pinned:** Non-empty `product_version` and `client_version` plus `component` (`collector` or `installer`).
- [ ] **Bounded redacted diagnostics:** `redacted: true`, `redaction_marker: "[REDACTED-SYNTHETIC]"`, `0 < byte_size <= 65536`, `0 < line_count <= 500`, SHA-256 `digest` (`sha256:<64 hex>`), and zero unredacted secret/credential/serial fields.
- [ ] **Support owner assigned:** One of `SUPPORT_TRIAGE_ONCALL`, `COLLECTOR_ENGINEERING_ONCALL`, `INSTALLER_PLATFORM_ONCALL`, or `RELEASE_MANAGER`.
- [ ] **Verified next step:** Explicit `verified_next_step` (`action`, `verified: true`, `requests_devices_or_credentials: false`).
- [ ] **Lineage & explicit unknowns:** Valid `lineage` in `user_data` and explicit `unverified_fields` list.
- [ ] **Bounded retention attached:** `collection: "user_data"`, `ttl_days` in `[1, 90]` (default `30`), `consent_scoped: true`, `deletion_tombstone_on_expiry: true`.

## 5. Support Triage Decision Tree & Non-Defect Separation

```mermaid
flowchart TD
    S["Intake Ticket + Scenario"] --> G0{"Environment disposable<br/>and non-live?"}
    G0 -- "no (production / live)" --> B0["block_out_of_scope (not_supported)"]
    G0 -- "yes" --> G1{"support_diagnostics_consent<br/>== active?"}
    G1 -- "no" --> B1["block_missing_or_revoked_consent"]
    G1 -- "yes" --> G2{"Bounded, redacted, zero<br/>device/credential requests?"}
    G2 -- "no" --> B2["block_unredacted_or_prohibited_request"]
    G2 -- "yes" --> G3{"target_collection == user_data<br/>and compute_opt_in == false?"}
    G3 -- "no" --> B3["block_architectural_boundary_violation"]
    G3 -- "yes" --> G4{"product_version, support_owner,<br/>verified_next_step, digest valid?"}
    G4 -- "no" --> B4["block_incomplete_ticket"]
    G4 -- "yes" --> G5{"reported_cause?"}
    G5 -- "denied_permission" --> U1["triage_unsupported_denied_permission<br/>(unsupported_cause, is_defect=false)"]
    G5 -- "old_client or retired version" --> U2["triage_unsupported_old_client<br/>(unsupported_cause, is_defect=false)"]
    G5 -- "collector_failure / install_failure<br/>on supported client" --> G6{"Handover owner + retention +<br/>unverified_fields explicit?"}
    G6 -- "no" --> B5["block_incomplete_handover"]
    G6 -- "yes" --> E1["escalate_verified_defect_candidate<br/>(supported_defect_candidate, is_defect=true)"]
    G5 -- "unknown / unrecognized" --> B6["block_unknown_cause"]
```

### Role-Play Rule: Unsupported Causes Are Never Defects

- **Denied permission (`denied_permission`):** Treated as `classification: "unsupported_cause"`, `is_defect: false`, `escalate_as_defect: false`, with next step `request_user_or_admin_permission_grant_without_credentials`. Any attempt to file it with `claim_as_defect: true` fails closed (`block_unsupported_misclassified_as_defect`).
- **Old or retired client (`old_client` / `< 1.0.0` / sunset version):** Treated as `classification: "unsupported_cause"`, `is_defect: false`, `escalate_as_defect: false`, with next step `upgrade_to_supported_client_version`. Any attempt to file it with `claim_as_defect: true` fails closed (`block_unsupported_misclassified_as_defect`).

## 6. Escalation, Retention & Support Handover Matrix

| Stage / Failure Scope | Initial Owner | Escalation / Handover Target | Retention Policy (`user_data`) | Handover Gate |
| --- | --- | --- | --- | --- |
| Tier-1 intake & unsupported causes (`denied_permission`, `old_client`) | `SUPPORT_TRIAGE_ONCALL` | Remains `SUPPORT_TRIAGE_ONCALL` (no defect escalation) | `ttl_days: 30`, `consent_scoped: true`, tombstone on expiry | Complete ticket + verified non-defect next step |
| Supported collector failure (`collector_failure`) | `SUPPORT_TRIAGE_ONCALL` | `COLLECTOR_ENGINEERING_ONCALL` | `ttl_days: 30` (max `90`), legal-hold capable, tombstone on expiry | Bounded redacted diagnostics digest + explicit `unverified_fields` |
| Supported installer failure (`install_failure`) | `SUPPORT_TRIAGE_ONCALL` | `INSTALLER_PLATFORM_ONCALL` | `ttl_days: 30` (max `90`), legal-hold capable, tombstone on expiry | Bounded redacted diagnostics digest + explicit `unverified_fields` |
| Suspected exposure / unredacted leak during intake | `SUPPORT_TRIAGE_ONCALL` | `SECURITY_ONCALL_RESPONDER` (per [incident-response.md](../security/incident-response.md)) | Immediate intake block (`block_unredacted_or_prohibited_request`); quarantine | Fail-closed intake block; zero unredacted persistence |

## 7. Recorded Synthetic Control Outcomes

| Control ID | Kind | Expected | Actual | Decision / Classification |
| --- | --- | --- | --- | --- |
| `pos-collector-failure-handover` | `positive` | `observed_pass` | `observed_pass` | `escalate_verified_defect_candidate` -> `COLLECTOR_ENGINEERING_ONCALL` (`is_defect: true`) |
| `pos-installer-failure-handover` | `positive` | `observed_pass` | `observed_pass` | `escalate_verified_defect_candidate` -> `INSTALLER_PLATFORM_ONCALL` (`is_defect: true`) |
| `pos-roleplay-denied-permission-non-defect` | `positive` | `observed_pass` | `observed_pass` | `triage_unsupported_denied_permission` (`unsupported_cause`, `is_defect: false`) |
| `pos-roleplay-old-client-non-defect` | `positive` | `observed_pass` | `observed_pass` | `triage_unsupported_old_client` (`unsupported_cause`, `is_defect: false`) |
| `neg-revoked-consent-blocks-intake` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_missing_or_revoked_consent` (`consent_not_active:revoked`) |
| `neg-credential-or-device-request-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unredacted_or_prohibited_request` (`requests_devices_or_credentials_forbidden`) |
| `neg-unredacted-or-oversized-diagnostics-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unredacted_or_prohibited_request` (`unredacted_diagnostics_present`, bounds) |
| `neg-unsupported-cause-claimed-as-defect-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unsupported_misclassified_as_defect` (`denied_permission_cannot_be_represented_as_defect`) |
| `neg-unknown-cause-rejected` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_unknown_cause` (`unknown_cause_or_client:unknown_unclassified:1.5.0`) |
| `neg-incomplete-ticket-missing-next-step-blocked` | `negative_control` | `expected_fail_blocked` | `expected_fail_blocked` | `block_incomplete_ticket` (`missing_verified_next_step`) |
| `live-helpdesk-ticketing-integration` | `deferred` | `not_run` | `not_run` | Deferred to M6 live operations integration (`non_covered_cases`) |
| `live-user-device-support-intake` | `out_of_scope` | `not_supported` | `not_supported` | Live user/device telemetry or physical device intake rejected (`non_covered_cases`) |

## 8. Explicit Non-Covered Cases

- `live-helpdesk-ticketing-integration`: Live helpdesk ticketing webhook / SSO queue integration (`not_run` in offline synthetic verification; blocks operational approval).
- `live-user-device-support-intake`: Live production user accounts, real physical device serials, or remote device access (`not_supported` per architectural and work-item constraints).
- Automated remote remediation or compute workload execution during support triage (`not_supported`; `passive_discovery_only: true`, `compute_opt_in: false`).
- Operational release sign-off (`operational_approval_granted: false`).
