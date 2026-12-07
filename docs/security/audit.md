# Security Audit Records and Protected Access (`UAD-E16-WP12-T01`)

- **Issue:** [#1214](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1214) (Parent: `UAD-E16-WP12` / [#1198](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1198); Subtasks: `UAD-E16-WP12-T01-ST01` / [#1237](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1237), `UAD-E16-WP12-T01-ST02` / [#1238](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1238))
- **Fixture:** [`tests/fixtures/security/audit.json`](../../tests/fixtures/security/audit.json) (synthetic only, zero secrets, credentials, or real serials)
- **Contract implementation & tests:** [`e16_wp12_specify_security_audit_records_and_protected_acc.py`](e16_wp12_specify_security_audit_records_and_protected_acc.py), [`test_e16_wp12_specify_security_audit_records_and_protected_acc.py`](test_e16_wp12_specify_security_audit_records_and_protected_acc.py) · ST01 contract suite: [`test_e16_wp12_st01_define_audit_contract.py`](../../tests/contracts/test_e16_wp12_st01_define_audit_contract.py)
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Authentication](authentication.md), [Authorization](authorization.md), [Tenant isolation](tenant-isolation.md), [Consent](consent.md), [E14-14 retention policy](../architecture/contracts/e14-14-retention-policy.md), [E15-17 admin interface](../architecture/contracts/e15-17-admin-interface.md)

## 1. Architectural Invariants and Three-Collection Isolation

1. **Audit records stay inside `user_data`.** Security audit records (`user_data.audit_logs`, retention class `audit_logs`) reside exclusively in `user_data` under PostgreSQL Row-Level Security (RLS) keyed on `tenant_id`. Neither `hardware_catalog` nor `software_catalog` ever stores audit records, `tenant_id`, `device_id`, physical serial numbers, or raw payloads.
2. **Append-only immutability.** `user_data.audit_logs` permits `INSERT` (append) and restricted `SELECT` only. `UPDATE`, `DELETE`, `TRUNCATE`, and user-requested record deletion are prohibited (`audit_logs_immutable`). Subject deletion retains `audit_logs`, and retention expiry removes records strictly by `audit_logs` TTL while preserving aggregate counts (`E14-14`).
3. **Payload omits credentials and raw source bodies.** Audit records never carry secrets, tokens, passkeys, CPIDs, physical serial numbers, or raw source observation bodies (`raw_value`, `raw_payload`, `raw_body`, `source_body`, `raw_xml`, `raw_json`). Any unverified claim referenced by metadata must remain explicitly flagged (`unverified_claim: true`), and source lineage references (`correlation_id`, `source_id`, `source_record_id`) are kept separate from raw observation payloads.
4. **Passive discovery vs. compute participation.** Audit event types distinguish passive discovery consent (`consent.passive_discovery_granted`, `consent.passive_discovery_revoked`) from explicit compute participation (`consent.compute_opt_in_granted`, `consent.compute_opt_in_revoked`, `consent.execution_denied`).

## 2. Audit Event Contract (`UAD-E16-WP12-T01-ST01`)

### Schema, Version, and Retention Class

Every security audit record conforms to `schema_version = "1.0.0"`, `retention_class = "audit_logs"`, and `source_collection = "user_data"`:

| Field | Type / Constraint | Purpose |
| --- | --- | --- |
| `event_id` | UUIDv4/UUIDv5 string (required) | Globally unique idempotency key for event deduplication |
| `schema_version` | `"1.0.0"` (required) | Explicit contract version; unsupported versions fail closed |
| `retention_class` | `"audit_logs"` (required) | Fixed retention class aligned with `database/retention/retention_policy.py` |
| `event_type` | Documented enum (required) | Security-sensitive operation identifier from §3 |
| `operation_domain` | `authentication \| consent \| exports \| deletion \| admin` | Security domain classification |
| `actor_category` | `human_user \| tenant_admin \| collector_service \| platform_operator \| system_worker` | Verified caller category |
| `actor_id` | Non-empty opaque identifier | Pseudonymous actor reference (never raw email/password) |
| `action` | Non-empty action string | Specific operation attempted or completed |
| `tenant_scope` | `{tenant_id, scope_kind, device_id}` | Verified tenant/device boundary (`tenant` and `device` require UUID `tenant_id`; `device` requires UUID `device_id`) |
| `outcome` | `allowed \| denied \| error` | Distinguishes permitted actions, denied attempts, and sink errors |
| `observed_at` | Timezone-aware UTC timestamp (required) | Exact UTC instant when the security event occurred |
| `ingested_at` | Timezone-aware UTC timestamp (required) | Exact UTC instant when the audit sink persisted the record (`ingested_at >= observed_at`) |
| `ingestion_status` | `timely \| delayed` | `timely` when `ingested_at - observed_at <= 60s`; `delayed` when lag `> 60s` |
| `correlation_id` | Non-empty string | Request, enrollment, export, or deletion trace correlation ID |
| `source_collection` | `"user_data"` (required) | Collection boundary assertion |
| `metadata` | Redacted JSON object | Non-secret, non-raw context (`denial_reason` required when `outcome == "denied"`) |
| `operator_metadata` | Optional restricted JSON object | Operator-only diagnostics (`internal_audit_reason`, `sink_retry_count`, `source_ip_hash`, `policy_rule_id`, `node_region`); stripped from tenant reads and exports |

### Redaction, Validation, and Timestamp Semantics

- **Missing or naive timestamps fail closed.** Omitting `observed_at` or `ingested_at`, supplying `null`, supplying naive timestamps without UTC offset, or setting `ingested_at < observed_at` is rejected fail-closed before persistence.
- **Delayed ingestion is explicit.** When `ingested_at - observed_at > 60s` (for example during buffered retry after a transient sink outage), `ingestion_status` must equal `"delayed"`; claiming `"timely"` with lag `> 60s` (or `"delayed"` with lag `<= 60s`) is rejected (`ingestion_status_mismatch`).
- **Event ID deduplication.** Re-appending an identical `event_id` with an identical canonical payload is idempotent (`deduplicated`, single stored record). Re-appending the same `event_id` with a modified payload is rejected fail-closed (`conflicting_event_id_payload`) so historical audit events can never be overwritten.
- **Deterministic ordering.** Queries and exports return events in canonical `(observed_at ASC, ingested_at ASC, event_id ASC)` order regardless of arrival/retry order.
- **Credential and raw-body redaction.** Any event containing forbidden credential keys (`password`, `secret`, `api_key`, `access_token`, `private_key`, `passkey`, `cpid`, `unit_serial`, etc.), raw source payload keys (`raw_value`, `raw_payload`, `raw_body`, `source_body`, `raw_xml`, `raw_json`), or inline key-material patterns (PEM headers, JWTs) anywhere in `metadata` or `operator_metadata` is rejected fail-closed.

## 3. Documented Event Types (`UAD-E16-WP12-T01`)

Every security-sensitive operation across **authentication**, **consent**, **exports**, **deletion**, and **admin changes** has a documented event type, writer role, and restricted reader:

<!-- BEGIN event-catalog -->
| Event Type | Domain | Action | Allowed Actor Categories | Writer Role | Restricted Readers | Supported Outcomes |
| --- | --- | --- | --- | --- | --- | --- |
| `auth.enrollment_created` | `authentication` | `auth.enroll` | `collector_service, tenant_admin` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed, denied` |
| `auth.token_authenticated` | `authentication` | `auth.authenticate` | `human_user, tenant_admin, collector_service, platform_operator` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `auth.authentication_denied` | `authentication` | `auth.authenticate` | `human_user, tenant_admin, collector_service, platform_operator` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `denied` |
| `auth.credential_rotated` | `authentication` | `auth.rotate_credential` | `collector_service, tenant_admin, platform_operator` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed, denied` |
| `auth.credential_revoked` | `authentication` | `auth.revoke_credential` | `human_user, tenant_admin, platform_operator` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `consent.passive_discovery_granted` | `consent` | `consent.grant_passive_discovery` | `human_user, tenant_admin` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `consent.passive_discovery_revoked` | `consent` | `consent.revoke_passive_discovery` | `human_user, tenant_admin` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `consent.compute_opt_in_granted` | `consent` | `consent.grant_compute_opt_in` | `human_user, tenant_admin` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `consent.compute_opt_in_revoked` | `consent` | `consent.revoke_compute_opt_in` | `human_user, tenant_admin` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `consent.execution_denied` | `consent` | `consent.authorize_execution` | `collector_service, system_worker` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `denied` |
| `export.requested` | `exports` | `export.request` | `human_user, tenant_admin` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `export.completed` | `exports` | `export.generate` | `human_user, tenant_admin, system_worker` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `export.denied` | `exports` | `export.generate` | `human_user, tenant_admin, system_worker` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `denied` |
| `deletion.requested` | `deletion` | `deletion.request` | `human_user, tenant_admin` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `deletion.completed` | `deletion` | `deletion.complete` | `tenant_admin, system_worker` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `deletion.denied` | `deletion` | `deletion.complete` | `human_user, tenant_admin, system_worker` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `denied` |
| `admin.role_changed` | `admin` | `admin.update_role` | `tenant_admin` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `admin.policy_updated` | `admin` | `admin.update_policy` | `tenant_admin, platform_operator` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `allowed` |
| `admin.change_denied` | `admin` | `admin.change` | `human_user, tenant_admin, platform_operator` | `audit_writer_service` | `tenant_audit_reader, audit_operator_reader` | `denied` |
<!-- END event-catalog -->

## 4. Reader/Writer Separation and Sink Failure Expectations (`UAD-E16-WP12-T01-ST02`)

### Role Permission Matrix

Only the write-only emitter service role (`audit_writer_service`) may append events, and only explicitly restricted reader roles (`tenant_audit_reader` scoped to own tenant, or `audit_operator_reader` with signed opt-in) may query audit records. Ordinary tenant readers (`ordinary_tenant_member`), collectors (`collector_service`), and catalog maintainers (`catalog_maintainer`) cannot read tenant audit logs, and **no role** may edit or delete audit records:

<!-- BEGIN role-permissions -->
| Role | Append | Query Own Tenant | Query All Tenants | Export | Edit / Delete | View Operator Fields | Scope |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `audit_writer_service` | `true` | `false` | `false` | `false` | `false` | `false` | `append_only_service_emitter` |
| `tenant_audit_reader` | `false` | `true` | `false` | `true` | `false` | `false` | `own_tenant_redacted_no_operator_fields` |
| `ordinary_tenant_member` | `false` | `false` | `false` | `false` | `false` | `false` | `denied_tenant_audit_and_immutable` |
| `audit_operator_reader` | `false` | `true` | `true` | `true` | `false` | `true` | `signed_opt_in_operator_review_read_only` |
| `collector_service` | `false` | `false` | `false` | `false` | `false` | `false` | `no_direct_audit_sink_access` |
| `catalog_maintainer` | `false` | `false` | `false` | `false` | `false` | `false` | `zero_user_data_access` |
<!-- END role-permissions -->

### Export Projection Rule

- Exports produced for `tenant_audit_reader` strictly omit `operator_metadata` and every operator-only field (`internal_audit_reason`, `sink_retry_count`, `source_ip_hash`, `policy_rule_id`, `node_region`) at any nesting depth.
- Cross-tenant queries or exports by `tenant_audit_reader` fail closed (`tenant_mismatch`).
- Denied attempts (`outcome == "denied"`) remain visible to authorized restricted readers so security investigations can inspect denied authentication, consent, export, deletion, and admin attempts without exposing credentials or operator-only internals.

### Audit Sink Failure and Retry Expectations

1. **Fail-closed on unbuffered security-critical operations.** High-impact state mutations (`admin.role_changed`, `admin.policy_updated`, `deletion.completed`, `consent.compute_opt_in_revoked`, `export.completed`) fail closed (`audit_sink_unavailable`) if the audit sink rejects writes and durable spooling is unavailable—never silently completing without an audit record.
2. **Bounded retry with preserved `event_id` and `observed_at`.** Transient sink outages for retryable events buffer up to `max_buffer_events = 64` entries for up to `max_retries = 3` attempts (exponential backoff starting at `5s`), preserving the original `event_id` and `observed_at`. On recovery, the sink stamps the actual `ingested_at`, sets `ingestion_status = "delayed"` if lag exceeds `60s`, and deduplicates `event_id` if an earlier attempt partially committed.
3. **Buffer exhaustion fails closed.** Exceeding `max_buffer_events` or `max_retries` raises `audit_sink_buffer_exhausted` without dropping records silently or leaking payloads in error messages.

## 5. Doc-Sync Guarantee

`docs/security/test_e16_wp12_specify_security_audit_records_and_protected_acc.py` and `tests/contracts/test_e16_wp12_st01_define_audit_contract.py` parse both marker-delimited tables (`event-catalog` in §3 and `role-permissions` in §4) and assert exact alignment with `tests/fixtures/security/audit.json`, including `st01_contract_cases` and `st01_negative_controls`.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp12_st01_define_audit_contract.py docs/security/test_e16_wp12_specify_security_audit_records_and_protected_acc.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
