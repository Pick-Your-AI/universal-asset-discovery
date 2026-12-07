# Secret Issuance, Storage, and Rotation (`UAD-E16-WP11-T01`)

- **Issue:** [#1213](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1213) (`UAD-E16-WP11-T01`)
- **Parent:** [#1197](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1197) (`UAD-E16-WP11`)
- **Subtasks:** [#1235](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1235) (`UAD-E16-WP11-T01-ST01` — define lifecycle and custody), [#1236](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1236) (`UAD-E16-WP11-T01-ST02` — verify failure and redaction)
- **Fixture:** `tests/fixtures/security/secrets.json` (synthetic only; fabricated placeholder sentinels and zero real key material)
- **Implementation & verifier:** `docs/security/e16_wp11_specify_secret_issuance_storage_and_rotation.py`
- **Test suite:** `docs/security/test_e16_wp11_specify_secret_issuance_storage_and_rotation.py` · ST01 contract suite: `tests/contracts/test_e16_wp11_st01_define_lifecycle_and_custody.py`
- **Grounding:** [Three independent collections](../architecture/three-collections.md), [Security architecture](architecture.md), [Enrollment and identity lifecycle](authentication.md), [Action-by-role authorization](authorization.md), [At-rest encryption](encryption-rest.md), [Encryption in transit](encryption-transit.md), [Threat model](threat-model.md)

## 1. Core Secret Management Invariants

1. **Zero secrets in repositories, local reports, or telemetry.** Deployment credentials, key-management material, and collector credentials are never committed to source control, written into local collector reports, or emitted in operational telemetry. Configurations and manifests carry restricted secret references (`secretref://<env>/<secret_class>/<scope_id>[#<version>]`) only.
2. **Per-environment restricted references with strict dev/prod separation.** Every secret reference is bound to a single environment (`local_test`, `staging`, or `production`), a distinct issuer/KMS account, and a strict set of holder roles. No shared production credential is ever assumed or permitted for local testing, staging, or collector enrollment (`shared_production_credential_forbidden`).
3. **Collection and passive/compute boundaries remain intact.** Database credentials for `user_data` (`role_collector_ingest`) are isolated from curated catalog credentials (`role_catalog_maintainer` for `hardware_catalog` and `software_catalog`). Passive collector enrollment and ingestion credentials (`role_collector_client`) are strictly separate from optional compute execution credentials (`role_compute_worker`, which require explicit opt-in consent).
4. **Role- and environment-scoped resolution without value echoing.** Secret references resolve only when caller role, caller environment, validity window, and (where applicable) `(tenant_id, device_id)` binding match. Resolution receipts, diagnostic handles, logs, and errors never echo resolved secret values.
5. **Fail-closed resolution and reason-code-only redaction.** Absent references, unauthorized roles, cross-environment lookups, revoked or expired versions, expired rotation grace windows, and resolver backend failures all fail closed. Sanitized logs and API error responses emit **reason codes only** (`reason_code`), never dumping environment variables (`os.environ`), raw resolver payloads, or secret values.

## 2. Secret Classes, Lifecycle, and Custody Matrix (`UAD-E16-WP11-T01-ST01`)

Every deployment, key management, and collector secret class defines its issuance actor, holder role, distribution channel, rotation interval, revocation/expiration control, and architectural collection boundary.

<!-- BEGIN secret-classes -->
| Secret Class | Category | Issuance Actor | Holder Role | Distribution Channel | Rotation Interval | Revocation / Expiration | Collection Boundary |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `deploy_release_signing_key` | `deployment` | `release_root_ca_ceremony` | `role_release_ops` | `hsm_kms_signing_handle_only` | `90d` | `immediate_crl_and_kms_disable_max_1y` | `release_integrity_no_user_data` |
| `kms_userdata_cmek_handle` | `key_management` | `platform_kms_custodian` | `role_user_api` | `cloud_kms_iam_scoped_ref` | `90d_two_key_overlap` | `kms_key_disable_and_version_revoke` | `user_data` |
| `kms_catalog_key_handle` | `key_management` | `platform_kms_custodian` | `role_catalog_maintainer` | `cloud_kms_iam_scoped_ref` | `90d_two_key_overlap` | `kms_key_disable_and_version_revoke` | `hardware_catalog_and_software_catalog` |
| `db_userdata_service_cred` | `deployment` | `data_platform_secret_issuer` | `role_collector_ingest` | `workload_identity_secret_injector` | `30d` | `immediate_pg_role_revoke_and_cert_crl` | `user_data` |
| `db_catalog_maintainer_cred` | `deployment` | `data_platform_secret_issuer` | `role_catalog_maintainer` | `workload_identity_secret_injector` | `30d` | `immediate_pg_role_revoke_and_cert_crl` | `hardware_catalog_and_software_catalog` |
| `collector_enrollment_bootstrap` | `collector_credential` | `tenant_enrollment_service` | `role_collector_client` | `out_of_band_device_bootstrap_only` | `single_use_15m_ttl` | `immediate_revoke_on_consume_or_expiry` | `user_data_enrollment_only` |
| `collector_ingest_device_cred` | `collector_credential` | `tenant_enrollment_service` | `role_collector_client` | `enrolled_device_os_keystore_seal` | `30d_bounded_overlap` | `immediate_revocation_store_deny` | `user_data_ingest_submit_only` |
| `compute_execution_optin_cred` | `collector_credential` | `compute_consent_authority` | `role_compute_worker` | `opt_in_gated_workload_vault` | `7d_short_lived` | `immediate_revoke_on_consent_withdrawal` | `compute_execution_separate_from_passive` |
<!-- END secret-classes -->

## 3. Environment Separation & Restricted Reference Contract (`UAD-E16-WP11-T01-ST01`)

All secret references use the canonical URI form:

```text
secretref://<environment_namespace>/<secret_class_slug>/<scope_id>[#<version>]
```

| Environment | Reference Namespace | Isolated Issuer / KMS Account | Shared Production Credentials Allowed? | Intended Usage |
| --- | --- | --- | --- | --- |
| `local_test` | `local-test` | `issuer-nonprod-test-example` / `kms-nonprod-test-example` | `false` | Offline unit/contract tests with mock resolver & fabricated placeholder sentinels |
| `staging` | `staging` | `issuer-nonprod-staging-example` / `kms-nonprod-staging-example` | `false` | Pre-production integration and rotation drills |
| `production` | `production` | `issuer-prod-isolated-example` / `kms-prod-isolated-example` | `false` (isolated from nonprod) | Production runtime workloads only |

Strict rules enforced by `lint_environment_separation`:

1. **No production references in non-production environments.** Any `local_test` or `staging` configuration or collector enrollment template referencing `secretref://production/...` is rejected (`shared_production_credential_forbidden`).
2. **No shared issuer or KMS accounts across `production` and non-production.** Any test or collector enrollment config claiming a production issuer/KMS account is rejected (`shared_production_credential_forbidden`).
3. **No cross-environment reference reuse.** No identical `secret_ref` URI may appear across two different environments, and `production` configurations may never reference `local-test` or `staging` secret references (`shared_production_credential_forbidden`).
4. **No non-production cross-namespace leakage.** `local_test` and `staging` configurations may not reference each other's `secretref://` namespaces (`environment_mismatch`) or malformed URIs (`invalid_secret_ref`).

## 4. Rotation, Overlap Grace, and Revocation Rules

1. **Active issuance vs. verification overlap.** When a secret rotates (for example `v2026-05-01` -> `v2026-06-01`), the new version becomes `active` for all issuance and runtime connections. The retiring version transitions to `rotate_grace_verify_only` for a bounded `grace_seconds` window past `expires_at` (`verify_only` purpose only; disallowed for new issuance).
2. **Exact boundary expiration.** At or after `expires_at` (for `active` / ungraced versions) or `expires_at + grace_seconds` (for `rotate_grace_verify_only`), resolution fails closed (`secret_expired` or `rotation_grace_expired`).
3. **Authoritative revocation.** Any version marked `revoked` fails closed immediately (`secret_revoked`), even if `expires_at` has not yet elapsed.

## 5. Fail-Closed Reason Codes and Redaction Rules (`UAD-E16-WP11-T01-ST02`)

Every failure in secret resolution, environment separation linting, or report/telemetry scanning emits a sanitized log line (`{"reason_code": "<code>"}`) and a sanitized API error body (`{"code": "<code>", "status": <int>, "reason_code": "<code>", "details": {}}`) containing the reason code only—never secret values, environment variable dumps, or raw resolver payloads.

<!-- BEGIN reason-codes -->
| Reason Code | HTTP Status | Fail Closed | Trigger Condition |
| --- | --- | --- | --- |
| `secret_absent` | `403` | `true` | Requested secret reference or pinned version is missing from the resolver store |
| `access_denied` | `403` | `true` | Caller role is not authorized for the target secret reference or class |
| `environment_mismatch` | `403` | `true` | Caller environment does not match the restricted environment bound to the secret reference |
| `scope_mismatch` | `403` | `true` | Tenant or device scope does not match the collector credential binding |
| `secret_revoked` | `403` | `true` | Secret version is marked revoked in the authoritative custody store |
| `secret_expired` | `403` | `true` | Secret version is past its expires_at or before its not_before validity window |
| `rotation_grace_expired` | `403` | `true` | Retired secret version is past its bounded rotation overlap grace window |
| `shared_production_credential_forbidden` | `403` | `true` | Test, staging, or collector enrollment template references a production or shared cross-env credential |
| `secret_exposure_detected` | `422` | `true` | Repo artifact, local report, telemetry payload, or error body contains raw secret values or forbidden keys |
| `invalid_secret_ref` | `400` | `true` | Secret reference URI fails canonical secretref:// syntax or collection boundary validation |
| `resolver_unavailable` | `503` | `true` | Authoritative resolver store or permission check failed or raised an internal exception |
<!-- END reason-codes -->

## 6. Doc-Sync Guarantee and Verification

The tables in §2 (`<!-- BEGIN secret-classes -->`) and §5 (`<!-- BEGIN reason-codes -->`) are normative and verified for exact parity against `tests/fixtures/security/secrets.json` by `docs/security/test_e16_wp11_specify_secret_issuance_storage_and_rotation.py`.

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q docs/security/test_e16_wp11_specify_secret_issuance_storage_and_rotation.py tests/contracts/test_e16_wp11_st01_define_lifecycle_and_custody.py
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 -B /tmp/uad-preflight-audit.py <worktree> main
```
