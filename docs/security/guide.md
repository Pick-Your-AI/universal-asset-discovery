# Operational Privacy, Consent, and Access Control Guide (`UAD-E19-WP12-T01`)

- **Work items:** [UAD-E19-WP12-T01 (#1421)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1421) · parent [UAD-E19-WP12 (#1399)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1399) · subtask [UAD-E19-WP12-T01-ST01 (#1442)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1442)
- **Synthetic fixture:** [`tests/fixtures/security/e19-wp12-operational-privacy-consent.json`](../../tests/fixtures/security/e19-wp12-operational-privacy-consent.json) (synthetic only; zero real PII, serials, or credentials)
- **Executable verifier:** [`tests/contracts/e19_wp12_explain_operational_privacy_cons.py`](../../tests/contracts/e19_wp12_explain_operational_privacy_cons.py)
- **Contract test suite:** [`tests/contracts/test_e19_wp12_explain_operational_privacy_cons.py`](../../tests/contracts/test_e19_wp12_explain_operational_privacy_cons.py)
- **Grounded in:** [Three independent collections](../architecture/three-collections.md), [Discovery trust boundaries](../architecture/discovery.md), [ADR 0001](../adrs/0001-separate-collections.md), [ADR 0002](../adrs/0002-passive-source-contract.md), [ADR 0003](../adrs/0003-open-decisions.md), [Security architecture](architecture.md), [Enrollment & identity](authentication.md), [Authorization](authorization.md), [Tenant isolation](tenant-isolation.md), [Minimization & field allowlist](minimization.md), [Explicit consent](consent.md), [Consent management contract](../planning/tenant-device/consent-management.md), [Secrets & rotation](secrets.md), [Audit records](audit.md), [Retention](retention.md), [Subject deletion](deletion.md), [Incident response](incident-response.md), [E12-03 collector auth](../architecture/contracts/e12-03-auth-collector.md), [E13-03 auth policy](../architecture/contracts/e13-03-auth-policy.md), [E13-20 tenant isolation](../architecture/contracts/e13-20-isolation-tenant.md), [E14-14 retention policy](../architecture/contracts/e14-14-retention-policy.md), [Observation schema v1](../../schemas/observations/v1.json)

This guide defines the operational privacy, consent, tenant isolation, redaction, and placeholder-based credential rotation controls for Universal Asset Discovery. Every rule is source-pinned to repository contracts and verified offline with synthetic fixtures and defensive tabletop scenarios.

---

## 1. Architectural Invariants and Three-Collection Separation

1. **PostgreSQL isolates three independent schemas:** `user_data`, `hardware_catalog`, and `software_catalog` maintain separate tables, `NOLOGIN` application roles (`uad_ingest_writer`, `uad_tenant_reader`, `uad_raw_envelope_reader`, `uad_catalog_reader`, `uad_hw_catalog_writer`, `uad_sw_catalog_writer`), and lifecycle policies ([Three independent collections](../architecture/three-collections.md), [ADR 0001](../adrs/0001-separate-collections.md)).
2. **Unit-specific records remain strictly inside `user_data`:** Enrollments, platform-generated `device_id` UUIDs, tenant/user bindings, lawful-purpose physical serials, raw observation payloads, software installations, consent records, retention tombstones, and security audit logs reside exclusively inside `user_data` under `ENABLE` + `FORCE ROW LEVEL SECURITY`. Neither `hardware_catalog` nor `software_catalog` ever stores `tenant_id`, `device_id`, `unit_serial`, `serial_number`, or raw observation payloads.
3. **Source payload lineage and explicit unverified fields:** Every observation preserves `source_id`, `source_record_id`, `device_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_digest`, `normalized_value`, `catalog_id`, `match_confidence`, and `quality`. Unverified or unmatched claims keep `catalog_id: null`, `match_confidence: null`, and explicit `unverified: true` / `quality.state: "unknown"`—never guessed or silently promoted.
4. **Passive discovery never implies compute participation:** `passive_discovery` authorizes read-only inventory inspection (`boinc` `get_host_info`/`get_state`/`get_cc_status`/`get_disk_usage`, `foldingathome` `info`/`status_snapshot`, Phase 2 `GET`/read-only `osquery`) and defaults to `off` for workload execution. Compute participation requires a separate explicit `compute_participation` opt-in grant with complete `resource_limits` and separate `compute_execution_optin_cred` credentials ([Consent](consent.md), [ADR 0002](../adrs/0002-passive-source-contract.md)).
5. **Fail closed with zero hidden fallback:** Missing, pending, revoked, expired, policy-superseded, or cross-tenant checks deny immediately (`call_count == 0`, `rows_returned == 0`) with zero fallback to stale grants, prior versions, cached tokens, foreign tenants, or default-allow rules.

---

## 2. Authorized Inventory Scopes and Field Boundaries

Every inventory, catalog, and compute scope enforces deny-by-default purpose binding and field-level allowlisting per [Minimization](minimization.md) and [Authorization](authorization.md):

<!-- BEGIN inventory-scopes -->
| Scope ID | Capability / Action | Collection Boundary | Allowed Sources / Surfaces | Authorizes Work Execution | Requires Explicit Opt-In | Default State | Prohibited Fields |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `scope_passive_discovery` | `passive_discovery` (`hardware`, `software`) | `user_data` | `boinc` read-only RPC, `foldingathome` Bastet WS read-only, Phase 2 Fleet `GET` / `osquery` | `false` | `false` | `off` | `username, user_name, donor, donor_name, account_id, email, unit_serial, serial_number, host_cpid, cpid, passkey, auth_token, hostname, domain_name, ip_addr, mac_address, command, exec, attach_project` |
| `scope_compute_participation` | `compute_participation` (`compute`) | `user_data` | Separate opt-in gated workload vault (`TZ-EXEC`) | `true` | `true` | `off` | `unconsented_workload, missing_resource_limits, raw_credentials_in_logs` |
| `scope_tenant_inventory_read` | `inventory:read` (`tenant:read`) | `user_data` | `GET /api/v1/tenants/{tenant_id}/observations`, `/devices`, `/installations` via `uad_tenant_reader` | `false` | `false` | `off` | `raw_envelopes_synchronous_read, operator_metadata, cross_tenant_rows` |
| `scope_shared_catalog_read` | `catalog:read` | `hardware_catalog, software_catalog` | `GET /api/v1/hardware/catalog/*`, `/api/v1/software/catalog/*` via `uad_catalog_reader` | `false` | `false` | `unscoped_public` | `tenant_id, user_id, device_id, device_uuid, unit_serial, serial_number, raw_value, raw_payload` |
| `scope_catalog_curation` | `catalog:curate` | `hardware_catalog, software_catalog` | Service role `catalog_maintainer` admission gate only | `false` | `true` | `service_only` | `tenant_id, user_id, device_id, device_uuid, observation_id, unit_serial, serial_number, raw_value` |
<!-- END inventory-scopes -->

### Source-Pinned Allowlist Rules

- **Passive adapter allowlists (`minimization.md`):** Undeclared or prohibited keys (`passkey`, `cpid`, `host_cpid`, `auth_token`, `unit_serial`, `serial_number`, `username`, `email`, `hostname`, `ip_addr`, `mac_address`) are rejected before `raw_digest` sealing or catalog projection.
- **No catalog leakage (`E19-WP02`, `E19-WP04`):** `hardware_catalog` and `software_catalog` queries and admissions strip unit/tenant keys by exact key and substring (`serial`) and reject any request carrying `tenant_id` (`403 UAD_AUTH_TENANT_MISMATCH`).

---

## 3. Tenant Boundaries and Sensitive Access Paths (`T01` Acceptance Criterion)

Every sensitive access path defines an accountable **control owner**, its **PostgreSQL/API tenant boundary enforcement**, its **fail-closed response for denied consent**, and its **containment response for a suspected data leak** ([Security architecture](architecture.md), [Tenant isolation](tenant-isolation.md), [Incident response](incident-response.md)):

<!-- BEGIN sensitive-access-paths -->
| Path ID | Surface / Interface | Collection Boundary | Control Owner | Tenant Boundary Enforcement | Denied Consent Response | Suspected Data Leak Response |
| --- | --- | --- | --- | --- | --- | --- |
| `PATH-01-DEVICE-ENROLLMENT` | `interface_enroll_device` (`POST /v1/enrollments`) | `user_data` | `Tenant Enrollment Owner` | Single-use bootstrap ref (`secretref://.../collector-enrollment-bootstrap`); binds `(tenant_id, device_id)` in `user_data.enrollments`; cross-tenant enrollment unknown | `403 UAD_AUTH_FORBIDDEN`; zero device credentials issued; `auth.enrollment_created` (`denied`) logged without token bytes | `tenant_enrollment_responder` revokes enrollment + collector credential (`active -> revoked`), fences duplicate enrollment, creates hash-chained custody receipt (`lost_collector_identity`) |
| `PATH-02-PASSIVE-INGEST` | `interface_ingest_submit` (`POST /v1/observations:batch`) | `user_data` | `Ingestion Service Owner` | mTLS + Bearer `collector_ingest_device_cred` bound to enrollment `(tenant_id, device_id)`; body tenant/device override rejected `403` | `403 consent_denied` / `422 UAD_PASSIVE_POLICY_VIOLATION`; zero envelopes written; workload keys rejected; retry never falls back | `security_oncall_responder` fences device ingest (`fence_affected_device_ingest`), revokes exposed collector credential, quarantines unverified batches, escalates to `incident_commander` |
| `PATH-03-RAW-ENVELOPE-WRITE` | `interface_user_data_ingest_write` (`user_data.raw_envelopes`) | `user_data` | `Data Platform Owner` | `uad_ingest_writer` (`INSERT` only, no `BYPASSRLS`); `SET LOCAL uad.tenant_id` + `FORCE ROW LEVEL SECURITY`; idempotency `(tenant_id, source_id, source_record_id)` | Refuses new inserts after `revoked_at` / `expires_at` (`0` rows written); pre-revocation sealed lineage stays in `user_data` under retention/deletion rules | `platform_kms_custodian` freezes affected KMS key version, quarantines snapshot (`quarantine_backup_snapshot`), verifies `tenant_isolation_verifier` scope before recovery |
| `PATH-04-NORMALIZE-AND-MATCH` | `interface_match_lookup` (`services/ingest/normalize`, `matching`) | `user_data -> catalogs (RO)` | `Catalog Owner` | Outbox carries IDs only `(tenant_id, device_id, envelope_id)`; strips all unit/tenant keys before read-only `hardware_catalog` / `software_catalog` query | Halts projection for revoked/deleted device (`DeletionFence`); unmatched/unverified stays `catalog_id: null`, `match_confidence: null` | `Catalog Owner` + `tenant_isolation_verifier` audit catalog projection gate (`interface_catalog_promote`), purge leaked staging artifacts, freeze promotion pipeline |
| `PATH-05-SINGLE-TENANT-READ` | `interface_user_lifecycle` (`GET /api/v1/tenants/{tenant_id}/observations`) | `user_data` | `API and Dashboard Owner` | `TenantScope.from_principal(principal)`; path/context mismatch -> `403 UAD_AUTH_TENANT_MISMATCH`; foreign object -> `404 UAD_RESOURCE_NOT_FOUND`; RLS `uad.tenant_id` | `403` / `withdrawn_consent` or `expired_consent` blocks new read/collection with zero hidden fallback; `raw_evidence.disposition = "redacted"` | `security_oncall_responder` freezes tenant exports (`freeze_affected_tenant_exports`), revokes exposed session tokens, preserves redacted IR dossier in `encrypted_evidence_vault` |
| `PATH-06-SHARED-CATALOG-READ` | `GET /api/v1/hardware/catalog/*`, `/api/v1/software/catalog/*` | `hardware_catalog, software_catalog` | `API and Dashboard Owner` | **Tenant context MUST be `None`**; any `tenant_id` header/query/context fails closed `403 UAD_AUTH_TENANT_MISMATCH`; `uad_catalog_reader` has zero `user_data` grants | Not subject to tenant consent; unit/serial/tenant query params rejected `400` / `403` | `platform_security_lead` + `Catalog Owner` halt catalog API release, verify zero `user_data` fields via `hardware_catalog_no_unit_columns`, issue approved notice via `security_disclosure_approver` |
| `PATH-07-CONSENT-AND-COMPUTE-GATE` | `ConsentRegistry` & `DispatchGate` (`TZ-EXEC`) | `user_data` | `Consent Authority Owner` | Scoped strictly on `(tenant_id, device_id, capability)` with independent `consent_version`; shared `device_name` never bridges tenants | Fails closed (`revoked_consent` / `expired_consent` / `no_inventory_grant_authorizes_work_execution`); `call_count == 0`; emits `StopDirective` (`30s` deadline) for accepted work | `security_oncall_responder` immediately disables `compute_participation` (`paused_by_containment`), revokes `compute_execution_optin_cred`, emits `consent.execution_denied` audit marker |
| `PATH-08-ASYNC-RAW-EXPORT` | `build_bounded_export` / `H_UNRESOLVED_RAW_EXPORT` | `user_data` | `Data Platform Owner` | Dual-authorized `(tenant_id, subject_id)`; `TenantScope` mandatory; rows restricted to devices where the subject holds an active `primary_user` association in `user_data.device_associations`, and to rows ingested (server time, never the device-reported `observed_at`) at or after that association started (shared-user and administrator associations grant no raw rows; unassociated `device_id` rejected, no mapping fails closed); `HARD_ROW_CAP = 10000`; opaque cursor; receipt digest covers `applied_scope` and `scoped_device_ids`; synchronous raw read refused `403` | Denied (`403` / `withdrawn_consent` / `DeletionFence`); unapproved/unresolved async worker cannot execute | `security_oncall_responder` executes `freeze_affected_tenant_exports` (`sev1_critical`), quarantines staging bucket, requires `ProductionAuthorization` + custody receipts before re-enable |
| `PATH-09-AUDIT-LOG-ACCESS` | `user_data.audit_logs` (`audit_writer_service`, `tenant_audit_reader`) | `user_data` | `Security Audit Owner` | Append-only `INSERT` by `audit_writer_service`; `tenant_audit_reader` scoped to own `tenant_id` (`operator_metadata` stripped); `ordinary_tenant_member` denied | Audit logs remain immutable and retained across consent revocation (`audit_logs_immutable`); denied consent attempts emit redacted `consent.*` / `denied` marker | `Security Audit Owner` + `platform_security_lead` verify zero credential/raw-body leakage (`forbidden_payload_field`), restrict `audit_operator_reader` access to signed opt-in |
| `PATH-10-SUBJECT-DELETION` | `interface_user_lifecycle` (`DELETE` / subject deletion) | `user_data` | `User Data Platform Owner` | Step-up auth required (`step_up_verified = true`); `principal.tenant_id == request.tenant_id`; installs `DeletionFence`; catalogs untouched | Revocation triggers `expired_consent` sweep after `consent_grace` (unless held); unheld records replaced with payload-free `deletion_tombstones` | `incident_commander` halts restores containing deleted subjects (`reconcile_restore`), verifies identifier-free `DeletionReceipt` (`receipt_digest`), escalates via `private_security_ir_channel` |
<!-- END sensitive-access-paths -->

---

## 4. Redaction and Non-Leaking Error/Audit Rules

Every API error, resolver log, security audit record, and deletion/export receipt enforces strict redaction so credentials, raw source payloads, and cross-tenant existence are never exposed:

<!-- BEGIN redaction-rules -->
| Surface | Allowed Output Fields | Strictly Redacted / Forbidden Content | Failure Disposition on Leak / Violation |
| --- | --- | --- | --- |
| `external_auth_error` | `code` (`UAD_AUTH_UNAUTHENTICATED`, `UAD_AUTH_FORBIDDEN`, `UAD_AUTH_TENANT_MISMATCH`, `UAD_RESOURCE_NOT_FOUND`), generic `message`, `details: {}`, `request_id` | Internal `audit_reason`, `kid`, token/assertion bytes, `tenant_id`, `device_id`, `credential_id`, cross-tenant object existence | Renders byte-identical generic RFC 9457 problem document (`details: {}`); internal `audit_reason` stays server-side only |
| `secret_resolver_and_logs` | `{"reason_code": "<code>"}`, `OpaqueSecretLease` receipt (`secret_ref`, `secret_class`, `environment`, `version`, `redacted_value: "[REDACTED]"`) | Resolved secret values, `os.environ` dumps, raw resolver payloads, PEM blocks, JWTs, API keys, passwords | Fails closed (`secret_exposure_detected` `422` or `SecretReasonCode` `403`/`503`) with zero secret bytes logged |
| `security_audit_events` | `event_id`, `event_type`, `actor_category`, `actor_id` (pseudonymous), `tenant_scope`, `outcome`, `observed_at`, `ingested_at`, `ingestion_status`, `correlation_id`, redacted `metadata` (`denial_reason`) | `password`, `secret`, `api_key`, `access_token`, `private_key`, `passkey`, `cpid`, `host_cpid`, `unit_serial`, `serial_number`, `raw_value`, `raw_payload`, inline PEM/JWTs; `operator_metadata` stripped from tenant reads/exports | Sink rejects append fail-closed (`forbidden_payload_field`); `tenant_audit_reader` exports strip all operator-only keys |
| `observation_api_readback` | `observation_id`, `device_id`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `normalized_value`, `catalog_id`, `match_confidence`, `quality`, `raw_evidence: {"disposition": "redacted"}` | Synchronous raw payload bytes (`raw_value`), `host_cpid`, `passkey`, `unit_serial` | `uad_tenant_reader` denied `SELECT` on `raw_envelopes`; `include_raw` refused `403 UAD_AUTH_FORBIDDEN` |
| `deletion_and_ir_receipts` | `receipt_version`, `receipt_digest` (`sha256:...`), aggregate counts, opaque SHA-256 `blocked_backup_classes` / `blocked_legal_holds` | Raw `tenant_id`, `subject_id`, `device_id`, `actor_id`, `unit_serial`, `username`, `email`, raw secrets, raw source bodies | Fails closed (`receipt_redaction_violation` / `credential_content_forbidden_in_evidence`); public/tenant notices require `security_disclosure_approver` |
<!-- END redaction-rules -->

---

## 5. Credentials Rotation Instructions Using Placeholders

All configuration files, runbooks, and rotation templates use canonical placeholder references (`secretref://<environment_namespace>/<secret_class_slug>/<scope_id>[#<version>]`) and synthetic placeholder tokens—never real keys, PEM blocks, or production credentials in `local_test` or `staging` ([Secrets](secrets.md), [Authentication](authentication.md), [E12-03 collector auth](../architecture/contracts/e12-03-auth-collector.md)):

<!-- BEGIN credential-rotation-instructions -->
| Secret Class | Placeholder Reference Format | Holder Role | Rotation Interval & Overlap | Step-by-Step Placeholder Rotation Procedure | Revocation & Fail-Closed Cutoff |
| --- | --- | --- | --- | --- | --- |
| `collector_ingest_device_cred` | `secretref://<env_ns>/collector-ingest-device-cred/<synthetic_tenant_scope>#<version>` | `role_collector_client` | `30d_bounded_overlap` (`max_overlap = 3600s`) | 1. Verify active enrollment `(tenant_id, device_id)`. 2. Issue `<new_version>` in OS keystore seal. 3. Set `<old_version>` to `rotate_grace_verify_only` (`retire_at = min(now + overlap, old_expires_at)`). 4. Switch collector egress to `<new_version>`. 5. Confirm zero traffic on `<old_version>` and retire. | At `at >= retire_at` -> `401 UAD_AUTH_UNAUTHENTICATED` (`credential_retired_after_rotation` / `rotation_grace_expired`). Lost device requires `active -> revoked` before re-enrollment with new `device_id`. |
| `collector_enrollment_bootstrap` | `secretref://<env_ns>/collector-enrollment-bootstrap/<synthetic_tenant_scope>#<version>` | `role_collector_client` | `single_use_15m_ttl` | 1. Admin generates single-use bootstrap ref `<bootstrap_placeholder_ref>` out-of-band. 2. Collector redeems once (`issued -> active`). 3. Immediately consume/retire bootstrap ref. | Any reuse or redeem at `at >= expires_at` fails closed (`secret_revoked` / `secret_expired`). |
| `deploy_release_signing_key` | `secretref://<env_ns>/deploy-release-signing-key/<synthetic_release_scope>#<kid_version>` | `role_release_ops` | `90d` (`rollover_grace_seconds <= 3600s`) | 1. Mint successor key under `<new_kid>` in HSM/KMS ceremony (`not_before <= now < expires_at`). 2. Publish public verification key `<new_kid>` alongside retiring `<old_kid>` during bounded grace. 3. Sign new artifacts/tokens with `<new_kid>` only. | Unknown `kid` or `at >= expires_at + min(rollover_grace_seconds, max_rollover_grace_seconds)` fails closed (`401` `unknown_kid` / `key_rollover_expired`). |
| `kms_userdata_cmek_handle` | `secretref://<env_ns>/kms-userdata-cmek-handle/<synthetic_tenant_scope>#<key_version>` | `role_user_api` | `90d_two_key_overlap` | 1. Obtain `ProductionAuthorization` + prior custody receipts (if emergency). 2. Activate `<new_key_version>` in isolated `user_data` KMS account. 3. Retain `<old_key_version>` `verify_only` for re-wrap/decrypt overlap. 4. Disable retired version post-rewrap. | Disabled/revoked version fails closed (`secret_revoked`, zero plaintext fallback per `encryption-rest.md`). |
| `kms_catalog_key_handle` | `secretref://<env_ns>/kms-catalog-key-handle/<synthetic_catalog_scope>#<key_version>` | `role_catalog_maintainer` | `90d_two_key_overlap` | 1. Rotate independently in catalog KMS account (strictly isolated from `user_data`). 2. Promote `<new_key_version>` for `hardware_catalog` / `software_catalog`. | Zero access to `user_data`; disabled version fails closed (`secret_revoked`). |
| `db_userdata_service_cred` | `secretref://<env_ns>/db-userdata-service-cred/<synthetic_db_scope>#<version>` | `role_collector_ingest` | `30d` | 1. Provision `<new_version>` via workload identity injector (`uad_ingest_writer` RLS role). 2. Reload service pool (`DISCARD ALL` / clean lease). 3. Revoke `<old_version>` PostgreSQL role credential. | Immediate PG role revoke fails closed (`secret_revoked`); never shares credentials with `role_catalog_maintainer`. |
| `db_catalog_maintainer_cred` | `secretref://<env_ns>/db-catalog-maintainer-cred/<synthetic_db_scope>#<version>` | `role_catalog_maintainer` | `30d` | 1. Rotate `<new_version>` via workload identity injector scoped to `hardware_catalog` / `software_catalog` only. 2. Revoke `<old_version>`. | Immediate PG role revoke; zero `user_data` privileges. |
| `compute_execution_optin_cred` | `secretref://<env_ns>/compute-execution-optin-cred/<synthetic_device_scope>#<version>` | `role_compute_worker` | `7d_short_lived` | 1. Verify active `compute_participation` consent + valid `resource_limits`. 2. Issue short-lived `<new_version>` to `opt_in_gated_workload_vault`. 3. Retire previous version immediately. | Immediate revoke on `compute_participation` withdrawal (`secret_revoked` + `StopDirective`). |
<!-- END credential-rotation-instructions -->

### Placeholder Rotation Command Pattern (Non-Production Example)

```text
# Placeholders only — never embed real secrets or production refs in nonprod/docs:
#   <env_ns>      := staging | local-test
#   <scope_id>    := synthetic-tenant-alpha-dev-01
#   <old_version> := v2026-05-01
#   <new_version> := v2026-06-01
#   <fake_bearer> := placeholder-collector-token-example-do-not-use

1. Inspect custody & environment isolation (must reject any secretref://production/... in staging/local-test):
   resolve_secret_ref="secretref://<env_ns>/collector-ingest-device-cred/<scope_id>#<new_version>"
2. Transition <old_version> to rotate_grace_verify_only with bounded overlap <= 3600s.
3. Verify new credential emits OpaqueSecretLease receipt with redacted_value="[REDACTED]" and zero token bytes in logs.
4. Confirm old credential fails closed with reason_code="rotation_grace_expired" at retire_at.
```

---

## 6. Consent Expiry and Revocation Walkthrough (`UAD-E19-WP12-T01-ST01`)

This illustration walks a synthetic tenant (`aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa`) and device (`d1111111-1111-4111-8111-111111111111`) from initial `passive_discovery` grant through active collection to **revocation before the next read** (and separately through TTL expiry), proving **zero hidden fallback** and contrasting **stopped future collection** against **persisted historical evidence**:

```mermaid
sequenceDiagram
  autonumber
  participant Admin as "Tenant Admin (synthetic-admin-alpha)"
  participant Consent as "ConsentRegistry (user_data)"
  participant Collector as "Passive Collector (boinc/fah)"
  participant Audit as "Security Audit Sink (user_data.audit_logs)"

  Admin->>Consent: T0 Grant passive_discovery (v1, notice-2026-06, compute=off)
  Consent->>Audit: Append consent.passive_discovery_granted (redacted metadata)
  Collector->>Consent: T1 Read check (2026-06-05T12:00:00Z)
  Consent-->>Collector: allowed (consent_active) -> 1 raw_envelope + 1 observation persisted
  Admin->>Consent: T2 Revoke BEFORE next read (revoked_at=2026-06-10T08:00:00Z)
  Consent->>Audit: Append consent.passive_discovery_revoked (redacted metadata)
  Note over Consent: Historical grant retained with withdrawn_at (never deleted)
  Collector->>Consent: T3 Next read at exact boundary (at == 2026-06-10T08:00:00Z)
  Consent-->>Collector: DENIED (withdrawn_consent, zero hidden fallback)
  Consent->>Audit: Append redacted denial marker (denial_reason=withdrawn_consent)
  Collector->>Consent: T4 Subsequent collection attempt (2026-06-10T09:00:00Z)
  Consent-->>Collector: DENIED (withdrawn_consent, 0 new rows written)
```

<!-- BEGIN consent-expiry-walkthrough -->
| Step ID | Timestamp (UTC) | Action / Event | Consent State | Decision & Reason Code | Persisted in `user_data` | Future Collection State | Audit Marker (Redacted) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `CE-01-GRANT` | `2026-06-01T00:00:00Z` | `consent.grant_passive_discovery` (`notice-2026-06`, `expires_at=2026-06-15T12:00:00Z`) | `active` | `allowed` (`consent_active`) | Grant `g-synth-01` stored in `user_data.consents` (`compute_participation=off`) | Passive `hardware`/`software` allowed; compute blocked | `consent.passive_discovery_granted` (`outcome=allowed`, payload-free) |
| `CE-02-READ-ACTIVE` | `2026-06-05T12:00:00Z` | `passive_discovery` hardware probe (`boinc` `get_host_info`) | `active` | `allowed` (`consent_active`) | Sealed `raw_envelope` + `observation` (`observed_at`, `ingested_at`, `catalog_id=null`) | Ongoing passive collection active until revocation or expiry | Redacted observation lineage retained (`raw_digest` only) |
| `CE-03-REVOKE-BEFORE-NEXT-READ` | `2026-06-10T08:00:00Z` | `consent.revoke_passive_discovery` by `synthetic-admin-alpha` | `revoked` | `revoked` (terminal for `g-synth-01`) | `g-synth-01` **retained** with `withdrawn_at=2026-06-10T08:00:00Z`; pre-revocation `raw_envelope` & `observation` retained until retention sweep | **Stopped immediately** before next read | `consent.passive_discovery_revoked` (`outcome=allowed`, zero secret/raw payload) |
| `CE-04-BOUNDARY-READ-DENIED` | `2026-06-10T08:00:00Z` | Scheduled next read at exact `at == withdrawn_at` | `revoked` | `denied` (`withdrawn_consent`; **zero hidden fallback**) | Zero new `raw_envelopes` or `observations`; prior grant history intact | Blocked (`0` rows collected; no fallback to prior notice/tenant/cache) | Redacted denial marker (`denial_reason=withdrawn_consent`, `forbidden_fallback=false`) |
| `CE-05-POST-REVOKE-DENIED` | `2026-06-10T09:00:00Z` | Subsequent collection / compute probe after revocation | `revoked` | `denied` (`withdrawn_consent` / `no_inventory_grant_authorizes_work_execution`) | Zero new observations; `audit_logs` grows with redacted denial event | Blocked; any accepted compute task receives `StopDirective` (`30s` deadline) | `consent.execution_denied` (`outcome=denied`, redacted `metadata`) |
| `CE-06-EXPIRED-BOUNDARY` | `2026-06-15T12:00:00Z` | Separate TTL-expiry fixture evaluated at `at == expires_at` (vs `expires_at - 1s` allowed) | `expired` | `denied` (`expired_consent`; **zero hidden fallback**) | Expired grant retained in `user_data.consents`; pre-expiry observations retained until TTL | Blocked (`0` rows collected; re-enable requires fresh opt-in + incremented `consent_version`) | Redacted denial marker (`denial_reason=expired_consent`) |
<!-- END consent-expiry-walkthrough -->

### Persisted Evidence vs. Stopped Future Collection (`ST01`)

<!-- BEGIN persisted-vs-stopped -->
| Artifact / Capability | Status After Revocation or Expiry | Collection | Governing Invariant |
| --- | --- | --- | --- |
| `future_passive_discovery_reads` | `stopped_immediately` (`0` new reads or probes admitted) | `user_data` | Revocation wins at `at == withdrawn_at`; expiry wins at `at == expires_at`; zero hidden fallback |
| `future_compute_execution` | `stopped_immediately` (`call_count == 0`, `StopDirective` for accepted work) | `user_data` | Separate explicit `compute_participation` opt-in required; revocation halts pending & accepted tasks |
| `historical_consent_grant_record` | `persisted` (`withdrawn_at` / `expires_at` recorded; never deleted) | `user_data` | Audit history survives revocation; re-enabling requires new grant with incremented `consent_version` |
| `pre_revocation_observations_and_raw_envelopes` | `persisted_until_retention_or_deletion` (subject to `consent_grace` + legal hold) | `user_data` | Source lineage (`observed_at`, `ingested_at`, `raw_digest`) preserved until TTL/deletion replaces rows with payload-free tombstones |
| `security_audit_logs` | `persisted_immutable` (redacted denial & revocation markers retained) | `user_data` | Append-only `audit_logs`; consent revocation never deletes audit records early |
| `curated_catalog_definitions` | `persisted_unaffected` (zero unit/tenant identifiers present) | `hardware_catalog, software_catalog` | Shared product definitions are exempt from tenant consent revocation and tenant TTL |
<!-- END persisted-vs-stopped -->

---

## 7. Defensive Tabletop Scenarios (`T01` Testing Requirements)

All scenarios below run 100% offline with synthetic tokens, placeholder `secretref://` URIs, and proof of fail-closed access ([`tests/contracts/test_e19_wp12_explain_operational_privacy_cons.py`](../../tests/contracts/test_e19_wp12_explain_operational_privacy_cons.py)):

<!-- BEGIN tabletop-scenarios -->
| Scenario ID | Control / Path Exercised | Synthetic Token / Fixture Input | Expected Fail-Closed Outcome | Redacted Audit / Error Proof |
| --- | --- | --- | --- | --- |
| `TT-01-CONSENT-REVOKED-BEFORE-READ` | `PATH-02`, `PATH-05`, `ST01` | Grant `g-synth-01` active at `T1`, revoked at `T2 = 2026-06-10T08:00:00Z` before next read `T3` | Allowed at `T1`; denied at `T3` (`at == withdrawn_at`) and `T4` with `withdrawn_consent` and zero hidden fallback | `consent.passive_discovery_revoked` + redacted denial marker retained; zero secrets/raw payloads |
| `TT-02-CONSENT-EXPIRED-BOUNDARY` | `PATH-07`, `ST01` | Grant `g-synth-exp-01` with `expires_at = 2026-06-15T12:00:00Z` | Allowed at `11:59:59Z`; denied at `12:00:00Z` (`expired_consent`) with zero fallback to stale/foreign grants | Redacted denial marker (`denial_reason=expired_consent`); historical grant retained |
| `TT-03-PASSIVE-TO-COMPUTE-BLOCKED` | `PATH-07` (`ConsentGate`) | Active `passive_discovery` grant attempting `compute` / `fetch_work` with synthetic collector token | Denied (`no_inventory_grant_authorizes_work_execution`); execution `call_count == 0` | `consent.execution_denied` (`outcome=denied`, redacted `metadata`) |
| `TT-04-CROSS-TENANT-TOKEN-PROBE` | `PATH-05`, `PATH-06` | Synthetic `tenant_b` principal probing `tenant_a` path, `tenant_a` object UUID, and catalog with `tenant_id` | Path mismatch -> `403 UAD_AUTH_TENANT_MISMATCH`; object probe -> `404 UAD_RESOURCE_NOT_FOUND`; catalog leak -> `403`; `0` rows | External RFC 9457 envelope has `details: {}` and zero tenant/device/audit-reason leakage |
| `TT-05-CREDENTIAL-ROTATION-GRACE-AND-REVOKE` | `secrets.md`, `PATH-02` | `secretref://staging/collector-ingest-device-cred/synthetic-scope-01` rotating `v1 -> v2` with `3600s` overlap | `v1` verify-only within grace, denied at `retire_at` (`rotation_grace_expired`), `v2` revoked immediately (`secret_revoked`) | Resolver log emits `{"reason_code": "..."}` only; `OpaqueSecretLease` renders `[REDACTED]` |
| `TT-06-SUSPECTED-LEAK-CONTAINMENT-AND-REDACTION` | `PATH-03`, `PATH-08`, `PATH-09` | Suspected exposure (`sev1_critical`) with synthetic leaked `api_key` probe in audit/telemetry payload | Exports frozen, exposed token revoked, `secret_exposure_detected` / `forbidden_payload_field` blocks raw leak, custody chain preserved | Hash-chained custody receipts contain `artifact_sha256` only; external notice requires `security_disclosure_approver` |
<!-- END tabletop-scenarios -->

---

## 8. Offline Verification

Run the contract suite, artifact validator, and preflight audit from `<worktree>` using Python 3.12+ stdlib and synthetic fixtures only:

```bash
cd <worktree>
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/contracts/test_e19_wp12_explain_operational_privacy_cons.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check 845a4548d04906d2df0ff88889c6c109d339efe2...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> 845a4548d04906d2df0ff88889c6c109d339efe2
```
