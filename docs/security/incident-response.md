# Incident Triage, Control, and Communication Requirements (`UAD-E16-WP22-T01`)

- **Issue:** [#1224](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1224) (`UAD-E16-WP22-T01`)
- **Parent:** [#1208](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1208) (`UAD-E16-WP22`)
- **Subtasks:** [#1299](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1299) (`UAD-E16-WP22-T01-ST01` — design incident decision matrix), [#1300](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1300) (`UAD-E16-WP22-T01-ST02` — specify evidence preservation and renewal)
- **Fixture:** [`tests/fixtures/security/incident-response.json`](../../tests/fixtures/security/incident-response.json) (synthetic only; zero secrets, credentials, or real device serials)
- **Contract implementation & tests:** [`e16_wp22_incident_triage_control_and_communication_requir.py`](e16_wp22_incident_triage_control_and_communication_requir.py), [`test_e16_wp22_incident_triage_control_and_communication_requir.py`](test_e16_wp22_incident_triage_control_and_communication_requir.py), [`test_e16_wp22_st01_design_incident_decision_matrix.py`](../../tests/contracts/test_e16_wp22_st01_design_incident_decision_matrix.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security reporting policy](../../SECURITY.md), [Security architecture](architecture.md), [Enrollment and identity lifecycle](authentication.md), [Action-by-role authorization](authorization.md), [At-rest encryption](encryption-rest.md), [Secret issuance and rotation](secrets.md), [Security audit records](audit.md), [Subject deletion](deletion.md), [Threat model](threat-model.md)

## 1. Architectural Invariants and Three-Collection Isolation

1. **Incident records and unit identifiers remain strictly inside `user_data`.** PostgreSQL isolates `user_data`, `hardware_catalog`, and `software_catalog`. Tenant-scoped incident scope assessments, affected `tenant_id` and `device_id` UUIDs, compromised or duplicate `enrollment_id` records, and containment freezes live exclusively inside `user_data` (protected by Row-Level Security). Neither `hardware_catalog` nor `software_catalog` ever stores `tenant_id`, `device_id`, `unit_serial`, `serial_number`, raw observation payloads, or incident evidence.
2. **Preserve source payload lineage and keep unverified claims explicit.** Evidence items record non-sensitive lineage references (`source_id`, `source_record_id`, `observation_id`, `backup_manifest_id`, `payload_sha256`) and dual UTC timestamps (`observed_at`, `collected_at`, `preserved_at`) without copying raw observation bodies or credential values. Any unverified attribution or speculative claim must be listed explicitly in `unverified_fields` with `verification_status: "unverified"`—never silently promoted to confirmed fact.
3. **Passive discovery and compute opt-in separation holds during containment.** Suspected exposure, key failure, or lost collector identity containment immediately fences ingestion and sets `compute_participation` to `false` (`paused_by_containment`) for affected enrollments. Passive discovery never activates compute execution, and recovery never re-enables compute participation without a separate valid opt-in grant (`consent.md`).
4. **Zero credentials or raw secrets in evidence, dossiers, or notifications.** Incident dossiers, custody receipts, containment records, and notifications never carry passwords, API keys, bearer tokens, private keys, PEM blocks, JWTs, CPIDs, or physical serial numbers (`credential_content_forbidden_in_evidence`).
5. **Sensitive incident details stay in designated restricted channels.** Unredacted tenant/device UUIDs, key references, and forensic lineage remain confined to designated internal incident channels and encrypted evidence vaults. Public trackers and unauthenticated status pages carry only approved, redacted summaries.

## 2. Incident Classes, Ownership, Containment, and Communications (`UAD-E16-WP22-T01`)

Every in-scope incident class—**suspected exposure**, **key failure**, and **lost collector identity**—assigns a first responder, required containment decisions, escalation path, disclosure approval authority, designated sensitive channels, and collection boundary:

<!-- BEGIN incident-classes -->
| Incident Class | Default Severity | First Responder | Containment Decisions | Escalation Path | Disclosure Approval | Designated Channels | Collection Boundary |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `suspected_exposure` | `sev1_critical` | `security_oncall_responder` | `freeze_affected_tenant_exports, revoke_exposed_session_tokens, fence_affected_device_ingest, disable_compute_optin_if_active` | `security_oncall_responder -> incident_commander -> platform_security_lead` | `security_disclosure_approver` | `private_security_ir_channel, encrypted_evidence_vault, operator_approval_queue, authenticated_tenant_notice_portal` | `user_data` |
| `key_failure` | `sev1_critical` | `platform_kms_custodian` | `quarantine_backup_snapshot, halt_restore_jobs, freeze_affected_key_version_issuance, disable_compute_optin_if_active` | `platform_kms_custodian -> incident_commander -> platform_security_lead` | `security_disclosure_approver` | `private_security_ir_channel, encrypted_evidence_vault, operator_approval_queue, authenticated_tenant_notice_portal` | `user_data_and_kms_custody` |
| `lost_collector_identity` | `sev2_high` | `tenant_enrollment_responder` | `revoke_collector_credential, fence_duplicate_enrollment, quarantine_unverified_ingest_batches, disable_compute_optin_if_active` | `tenant_enrollment_responder -> security_oncall_responder -> incident_commander -> platform_security_lead` | `security_disclosure_approver` | `private_security_ir_channel, encrypted_evidence_vault, operator_approval_queue, authenticated_tenant_notice_portal` | `user_data_enrollment_only` |
<!-- END incident-classes -->

### Incident Class Rules

1. **Suspected exposure (`suspected_exposure`):** Triggered by suspected unauthorized disclosure of `user_data` observations, export staging artifacts, backup objects, or credential-bearing logs. First responder immediately freezes affected exports and fences ingestion while `tenant_isolation_verifier` confirms whether scope is single-tenant or cross-tenant.
2. **Key failure (`key_failure`):** Triggered by compromised, corrupted, missing, or tampered cryptographic/KMS/backup keys or tampered backup verification notifications. First responder quarantines affected backup snapshots, halts restores (with zero plaintext fallback per `encryption-rest.md`), and freezes issuance on the affected key version until operator-authorized rotation completes.
3. **Lost collector identity (`lost_collector_identity`):** Triggered by lost, stolen, cloned, or duplicate-enrolled collector credentials (`device_id` / `enrollment_id` collision or unrecoverable OS keystore). First responder revokes the active collector credential (`authentication.md`), fences duplicate enrollment attempts, and ensures compute execution is disabled before issuing any re-enrollment under operator authority. Duplicate enrollment with suspected credential cloning or active compute participation escalates immediately to `sev1_critical`.

## 3. Time-Bound Severity Decision Matrix and Lifecycle Transitions (`UAD-E16-WP22-T01-ST01`)

### Severity Decision Matrix

Each severity level defines an explicit owner role, first responder, tenant-scope verifier, escalation target, recovery approver, closure approver, and strict timeboxes (in minutes) from `detected_at`:

<!-- BEGIN severity-matrix -->
| Severity | Owner Role | First Responder | Tenant Scope Verifier | Escalation Target | Recovery Approval | Closure Approval | Ack SLA (min) | Triage SLA (min) | Escalation SLA (min) | Review Cadence (min) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `sev1_critical` | `incident_commander` | `security_oncall_responder` | `tenant_isolation_verifier` | `platform_security_lead` | `platform_security_lead` | `incident_commander` | `15` | `30` | `30` | `60` |
| `sev2_high` | `security_oncall_responder` | `tenant_enrollment_responder` | `tenant_isolation_verifier` | `incident_commander` | `incident_commander` | `security_oncall_responder` | `30` | `60` | `120` | `240` |
| `sev3_medium` | `platform_security_engineer` | `platform_security_engineer` | `tenant_isolation_verifier` | `security_oncall_responder` | `security_oncall_responder` | `platform_security_engineer` | `120` | `240` | `480` | `1440` |
| `sev4_low` | `platform_security_engineer` | `platform_security_engineer` | `tenant_isolation_verifier` | `platform_security_engineer` | `platform_security_engineer` | `platform_security_engineer` | `480` | `1440` | `2880` | `10080` |
<!-- END severity-matrix -->

### Incident Lifecycle State Transitions

```mermaid
stateDiagram-v2
  [*] --> DETECTED
  DETECTED --> ACKNOWLEDGED : acknowledge (within Ack SLA)
  ACKNOWLEDGED --> TRIAGED_SCOPE_VERIFIED : verify_tenant_scope (within Triage SLA)
  ACKNOWLEDGED --> ESCALATED : escalate_sla_or_impact
  TRIAGED_SCOPE_VERIFIED --> CONTAINED : execute_containment
  TRIAGED_SCOPE_VERIFIED --> ESCALATED : escalate_sla_or_impact
  CONTAINED --> ESCALATED : escalate_sla_or_impact
  ESCALATED --> CONTAINED : execute_containment
  CONTAINED --> RECOVERY_APPROVED : approve_recovery (scope + custody + operator_authority)
  RECOVERY_APPROVED --> RECOVERED : complete_recovery
  RECOVERED --> POST_INCIDENT_REVIEW : complete_review
  POST_INCIDENT_REVIEW --> CLOSED : close_incident
```

<!-- BEGIN state-transitions -->
| From State | Event | To State | Required Role | Requires Tenant Scope Verified | Requires Custody Receipts | Requires Operator Authority |
| --- | --- | --- | --- | --- | --- | --- |
| `DETECTED` | `acknowledge` | `ACKNOWLEDGED` | `first_responder_role` | `false` | `false` | `false` |
| `ACKNOWLEDGED` | `verify_tenant_scope` | `TRIAGED_SCOPE_VERIFIED` | `tenant_scope_verifier_role` | `true` | `false` | `false` |
| `TRIAGED_SCOPE_VERIFIED` | `execute_containment` | `CONTAINED` | `first_responder_role` | `true` | `true` | `false` |
| `ACKNOWLEDGED` | `escalate_sla_or_impact` | `ESCALATED` | `severity_owner_role` | `false` | `false` | `false` |
| `TRIAGED_SCOPE_VERIFIED` | `escalate_sla_or_impact` | `ESCALATED` | `severity_owner_role` | `false` | `false` | `false` |
| `CONTAINED` | `escalate_sla_or_impact` | `ESCALATED` | `severity_owner_role` | `true` | `true` | `false` |
| `ESCALATED` | `execute_containment` | `CONTAINED` | `escalation_target_role` | `true` | `true` | `false` |
| `CONTAINED` | `approve_recovery` | `RECOVERY_APPROVED` | `recovery_approval_role` | `true` | `true` | `true` |
| `RECOVERY_APPROVED` | `complete_recovery` | `RECOVERED` | `platform_operator` | `true` | `true` | `true` |
| `RECOVERED` | `complete_review` | `POST_INCIDENT_REVIEW` | `severity_owner_role` | `true` | `true` | `false` |
| `POST_INCIDENT_REVIEW` | `close_incident` | `CLOSED` | `closure_approval_role` | `true` | `true` | `false` |
<!-- END state-transitions -->

Transition enforcement rules:
1. **Time-bound acknowledgement and triage:** Acknowledgement must occur at or before `detected_at + acknowledge_sla_minutes`, and tenant-scope verification must occur at or before `detected_at + triage_and_tenant_scope_sla_minutes`. Missing an SLA without an explicit escalation transition fails validation (`sla_breached_without_escalation`).
2. **Tenant-scope verification gate:** No incident may enter `CONTAINED`, `RECOVERY_APPROVED`, `RECOVERED`, or `CLOSED` until `tenant_scope_verified` is `true`, affected `tenant_id` values are bounded to `user_data`, and `catalog_schemas_unaffected` is confirmed `true`.
3. **Clear transition to review and closure:** Every recovery ends in `POST_INCIDENT_REVIEW` followed by `CLOSED` under `closure_approval_role` with complete evidence custody and verified communication approvals.

## 4. Evidence Preservation, Custody Receipts, and Operator-Authorized Renewal (`UAD-E16-WP22-T01-ST02`)

### Non-Sensitive Evidence and Timestamp Invariants

1. **Non-sensitive identifiers only:** Evidence records capture `evidence_id`, `incident_id`, `collection` (`user_data`), `tenant_id` (UUID), `device_id` (UUID, when device-scoped), `enrollment_id`, `source_id`, `source_record_id`, `observation_id`, `key_ref`, `key_version`, `backup_manifest_id`, and `artifact_sha256` (`sha256:<64-hex>`). Raw secrets, key bytes, PEMs, passkeys, CPIDs, physical serial numbers, and raw source observation bodies are strictly prohibited.
2. **Timezone-aware UTC timestamps and causal ordering:** Every evidence item records `observed_at`, `collected_at`, and `preserved_at` as timezone-aware UTC timestamps satisfying `observed_at <= collected_at <= preserved_at`.
3. **Explicit unverified fields:** Unconfirmed claims (such as suspected tamper origin or host clone provenance) remain listed in `unverified_fields` with `verification_status: "unverified"` until independently corroborated.

### Hash-Chained Custody Receipts

Every evidence artifact requires a contiguous, hash-chained sequence of custody receipts (`sequence = 1, 2, ...`):

- **Sequential continuity:** `sequence` starts at `1` and increments by `1` with zero gaps.
- **Handoff continuity:** For every `i > 1`, `receipt[i].from_custodian_role == receipt[i - 1].to_custodian_role` and `receipt[i].timestamp >= receipt[i - 1].timestamp`.
- **Digest continuity:** Every receipt records the identical `artifact_sha256` as the evidence record; any mismatch fails closed (`custody_digest_mismatch`).
- **Cryptographic receipt linkage:** Receipt `1` sets `previous_receipt_sha256 = "genesis"`; every subsequent receipt sets `previous_receipt_sha256` to `"sha256:" + sha256(canonical_json(receipt[i - 1]))`.
- **Restricted storage channel:** Every receipt must specify `storage_channel: "encrypted_evidence_vault"` (never a public or unencrypted channel).

### Pre-Action Authorization and Operator-Gated Credential Renewal

Production state-changing actions—`revoke_collector_credential`, `rotate_kms_key`, `quarantine_backup_snapshot`, `freeze_tenant_exports`, `reissue_collector_identity`, and `issue_external_disclosure`—fail closed unless preceded by an explicit `ProductionAuthorization` record:

1. **Prior evidence custody required:** `custody_receipt_ids` must be non-empty and reference verified custody receipts preserved **before** `executed_at`.
2. **Operator authority required for credential/key actions:** `rotate_kms_key`, `revoke_collector_credential`, and `reissue_collector_identity` require `operator_authority_verified: true`, an authorized approver role (`platform_operator`, `platform_kms_custodian`, `platform_security_lead`, or `incident_commander` acting under signed operator authority), and a valid `signed_opt_in_ref`.
3. **Causal ordering:** `authorized_at` must be a timezone-aware UTC timestamp with `authorized_at <= executed_at`.

## 5. Approved Communication Channels and Redaction Rules (`UAD-E16-WP22-T01`)

<!-- BEGIN communication-channels -->
| Channel ID | Confidentiality Tier | Allows Sensitive Identifiers | Requires Disclosure Approval | Allowed Sender Roles |
| --- | --- | --- | --- | --- |
| `private_security_ir_channel` | `restricted_incident` | `true` | `false` | `security_oncall_responder, platform_kms_custodian, tenant_enrollment_responder, tenant_isolation_verifier, incident_commander, platform_security_lead, platform_security_engineer` |
| `encrypted_evidence_vault` | `restricted_forensic` | `true` | `false` | `security_oncall_responder, platform_kms_custodian, tenant_enrollment_responder, platform_operator, incident_commander` |
| `operator_approval_queue` | `restricted_operator` | `true` | `false` | `incident_commander, platform_security_lead, platform_kms_custodian, platform_operator` |
| `authenticated_tenant_notice_portal` | `tenant_scoped_redacted` | `false` | `true` | `security_disclosure_approver, incident_commander` |
| `public_issue_tracker` | `public_redacted` | `false` | `true` | `security_disclosure_approver` |
| `unauthenticated_status_page` | `public_redacted` | `false` | `true` | `security_disclosure_approver` |
<!-- END communication-channels -->

Communication enforcement rules:
1. **No secrets on any channel:** Credential values, secret keys, PEM blocks, and raw payloads are forbidden on all channels, including private IR channels.
2. **No sensitive identifiers on public or tenant-notice channels:** `public_issue_tracker`, `unauthenticated_status_page`, and `authenticated_tenant_notice_portal` must never carry `device_id`, `enrollment_id`, `key_ref`, `source_record_id`, raw internal diagnostics, or cross-tenant `tenant_id` values (`sensitive_info_channel_violation`).
3. **Disclosure approval gate:** External tenant notices and public advisories fail closed unless approved by `disclosure_approval_role` (`security_disclosure_approver`) with `disclosure_approved: true`.

## 6. Paper Exercises & Synthetic Dossier Coverage

`tests/fixtures/security/incident-response.json` defines three complete, deterministic, synthetic paper exercises verified by `docs/security/test_e16_wp22_incident_triage_control_and_communication_requir.py`:

1. **Duplicate enrollment (`exercise_duplicate_enrollment`):** Fictional duplicate collector enrollment in `user_data` for synthetic `tenant_alpha` (`device_alpha_1`), pausing active compute opt-in, preserving hash-chained evidence without credential material, revoking and re-issuing collector identity under operator authority, and issuing approved redacted notifications.
2. **Tampered backup notification (`exercise_tampered_backup_notification`):** Fictional tampered backup verification alert for `manifest-synthetic-backup-2026-12-01` (`key_failure`, `sev1_critical`), quarantining the backup snapshot, halting restores with zero plaintext fallback, keeping unverified claim fields explicit, rotating KMS keys only after custody preservation and operator authority, and closing through post-incident review.
3. **Suspected exposure dossier (`exercise_suspected_exposure_dossier`):** Fictional suspected exposure of a tenant export staging reference in `user_data` (`suspected_exposure`), exercising `ESCALATED` SLA/impact escalation, export freeze, evidence custody verification, and channel-isolated disclosure.

### Timeboxed Decision Matrix Tabletop Coverage (`UAD-E16-WP22-T01-ST01`)

- **Sub-issue:** [#1299](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1299) (`UAD-E16-WP22-T01-ST01`)
- **ST01 fixture block:** `st01_decision_matrix_tabletops` in [`tests/fixtures/security/incident-response.json`](../../tests/fixtures/security/incident-response.json)
- **ST01 contract test suite:** [`tests/contracts/test_e16_wp22_st01_design_incident_decision_matrix.py`](../../tests/contracts/test_e16_wp22_st01_design_incident_decision_matrix.py)

Every severity level (`sev1_critical`, `sev2_high`, `sev3_medium`, `sev4_low`) is exercised end-to-end across time-bound acknowledgement, tenant-scope verification, escalation, containment, operator-authorized recovery approval, post-incident review, and closure:

<!-- BEGIN st01-decision-matrix-tabletops -->
| Exercise ID | Incident Class | Initial Severity | Final Severity | Ack Elapsed (min) | Triage Elapsed (min) | Escalated | Final State |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `st01_pos_sev1_critical_exact_ack_triage_sla` | `suspected_exposure` | `sev1_critical` | `sev1_critical` | `15.0` | `30.0` | `false` | `CLOSED` |
| `st01_pos_sev2_high_escalated_to_sev1_on_containment` | `lost_collector_identity` | `sev2_high` | `sev1_critical` | `30.0` | `60.0` | `true` | `CLOSED` |
| `st01_pos_sev3_medium_escalated_from_triaged_to_sev2` | `key_failure` | `sev3_medium` | `sev2_high` | `60.0` | `120.0` | `true` | `CLOSED` |
| `st01_pos_sev3_medium_exact_sla_un_escalated` | `lost_collector_identity` | `sev3_medium` | `sev3_medium` | `120.0` | `240.0` | `false` | `CLOSED` |
| `st01_pos_sev4_low_exact_sla_and_closure` | `lost_collector_identity` | `sev4_low` | `sev4_low` | `480.0` | `1440.0` | `false` | `CLOSED` |
| `st01_pos_sev1_critical_sla_breach_explicitly_escalated` | `suspected_exposure` | `sev1_critical` | `sev1_critical` | `20.0` | `28.0` | `true` | `CLOSED` |
<!-- END st01-decision-matrix-tabletops -->

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp22_incident_triage_control_and_communication_requir.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp22_st01_design_incident_decision_matrix.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check 7145f686f02d5e82da9795bac446226d3c73efa3...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> 7145f686f02d5e82da9795bac446226d3c73efa3
```
