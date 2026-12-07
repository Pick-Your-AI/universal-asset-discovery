# Security Control to Offline Regression Mapping (`UAD-E16-WP21-T01-ST01`)

- **Issue:** [#1255](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1255) (`UAD-E16-WP21-T01-ST01`)
- **Parent:** [#1223](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1223) (`UAD-E16-WP21-T01`) · [security-tests.md](security-tests.md) · [security-tests.json](../../tests/fixtures/security/security-tests.json) · [test_security_acceptance.py](test_security_acceptance.py)
- **ST01 Fixture:** [`tests/fixtures/security/security-tests-st01.json`](../../tests/fixtures/security/security-tests-st01.json) (synthetic only, zero credentials or PII)
- **Contract Test Suite:** [`tests/contracts/test_e16_wp21_st01_map_controls_to_offline_regression_fix.py`](../../tests/contracts/test_e16_wp21_st01_map_controls_to_offline_regression_fix.py)

> [!NOTE]
> The parent artifacts `docs/security/security-tests.md` and `tests/fixtures/security/security-tests.json` have SHA-256 digests pinned in [`tests/fixtures/release/e20-wp06/receipt.json`](../../tests/fixtures/release/e20-wp06/receipt.json). They are preserved byte-for-byte unchanged, and all `#1255` additions live in this companion document and `tests/fixtures/security/security-tests-st01.json`.

## 1. Defensively Scoped Controls and Gated Release Cases

Every security control defined by `UAD-E16-WP21-T01` maps to one defensively scoped offline result (fabricated principals, stub stores, zero live probes, zero adversarial exploits), the exact release case it gates, and the permission, privacy, and retention contracts it validates against.

<!-- BEGIN control-release-matrix -->
| Control ID | Disposition | Gate ID | Gated Release Case | Release Receipt |
| --- | --- | --- | --- | --- |
| `authz_permissions` | `observed_pass` | `REL-GATE-AUTHZ-PERMISSIONS` | `PRD-02-UPSTREAM-BETA-AND-SECURITY-GATES` | `tests/fixtures/release/e20-wp06/receipt.json` |
| `tenant_isolation` | `observed_pass` | `REL-GATE-TENANT-ISOLATION` | `PRD-10-NEG-CATALOG-LEAK-AND-COMPUTE-OPT-IN-BLOCKED` | `tests/fixtures/release/e20-wp06/receipt.json` |
| `consent` | `observed_pass` | `REL-GATE-CONSENT-OPT-IN` | `PRD-10-NEG-CATALOG-LEAK-AND-COMPUTE-OPT-IN-BLOCKED` | `tests/fixtures/release/e20-wp06/receipt.json` |
| `deletion_retention` | `observed_pass` | `REL-GATE-DELETION-RETENTION` | `PRD-03-DISPOSABLE-BACKUP-RESTORE-RECONCILIATION` | `tests/fixtures/release/e20-wp06/receipt.json` |
| `transport` | `observed_pass` | `REL-GATE-TRANSPORT-TLS13` | `PRD-02-UPSTREAM-BETA-AND-SECURITY-GATES` | `tests/fixtures/release/e20-wp06/receipt.json` |
| `secret_redaction` | `observed_pass` | `REL-GATE-SECRET-REDACTION` | `PRD-04-THREE-COLLECTIONS-AND-EXPLICIT-UNKNOWNS` | `tests/fixtures/release/e20-wp06/receipt.json` |
<!-- END control-release-matrix -->

## 2. Coverage Report Disposition Rules (`passed` vs `skipped` vs `unsupported`)

Test coverage reports strictly separate executed defensive passes (`observed_pass`) from deferred checks (`skipped`) and out-of-scope or prohibited actions (`unsupported`). Neither `skipped` nor `unsupported` entries are ever counted as passes, and synthetic coverage never grants operational approval (`operational_approval_granted: false`, `compute_opt_in: false`).

<!-- BEGIN coverage-disposition-matrix -->
| Entry ID | Category | Disposition | Blocks Operational Promotion | Release Case |
| --- | --- | --- | --- | --- |
| `authz_permissions` | `defensive_control` | `observed_pass` | `false` | `PRD-02-UPSTREAM-BETA-AND-SECURITY-GATES` |
| `tenant_isolation` | `defensive_control` | `observed_pass` | `false` | `PRD-10-NEG-CATALOG-LEAK-AND-COMPUTE-OPT-IN-BLOCKED` |
| `consent` | `defensive_control` | `observed_pass` | `false` | `PRD-10-NEG-CATALOG-LEAK-AND-COMPUTE-OPT-IN-BLOCKED` |
| `deletion_retention` | `defensive_control` | `observed_pass` | `false` | `PRD-03-DISPOSABLE-BACKUP-RESTORE-RECONCILIATION` |
| `transport` | `defensive_control` | `observed_pass` | `false` | `PRD-02-UPSTREAM-BETA-AND-SECURITY-GATES` |
| `secret_redaction` | `defensive_control` | `observed_pass` | `false` | `PRD-04-THREE-COLLECTIONS-AND-EXPLICIT-UNKNOWNS` |
| `live_postgres_rls_runtime_probe` | `deferred_runtime_control` | `skipped` | `true` | `PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED` |
| `native_f3_org_managed_host_probe` | `deferred_runtime_control` | `skipped` | `true` | `PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED` |
| `human_6a_operational_signoff_gate` | `deferred_approval_control` | `skipped` | `true` | `PRD-12-HUMAN-6A-SIGNOFF-AND-LIVE-POSTGRES-DEFERRED` |
| `loopback_socket_tls_when_sandbox_restricted` | `environment_restricted_control` | `skipped` | `false` | `PRD-02-UPSTREAM-BETA-AND-SECURITY-GATES` |
| `adversarial_exploit_payload_execution` | `prohibited_mode` | `unsupported` | `true` | `PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE` |
| `live_production_pii_telemetry_probe` | `out_of_scope_target` | `unsupported` | `true` | `PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE` |
| `byod_unmanaged_device_enrollment` | `out_of_scope_target` | `unsupported` | `true` | `PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE` |
| `unconsented_compute_workload_dispatch` | `prohibited_mode` | `unsupported` | `true` | `PRD-11-UNSUPPORTED-LIVE-PROD-BYOD-AND-COMPUTE` |
<!-- END coverage-disposition-matrix -->

## 3. Architectural and Contract Boundaries

- **PostgreSQL three-collection separation:** Per [`docs/architecture/three-collections.md`](../architecture/three-collections.md), unit-specific records, consent grants, deletion tombstones, and source payload lineage remain inside `user_data`; `hardware_catalog` and `software_catalog` never admit unit identifiers.
- **Explicit unverified fields & passive opt-in:** Deferred runtime and approval targets remain explicit in `skipped` entries with `unverified_field`, and passive discovery (`passive_discovery`) never authorizes `compute_participation`.
- **Cross-contract validation:** Fixture manifests validate directly against [`tests/fixtures/security/authorization.json`](../../tests/fixtures/security/authorization.json), [`tests/fixtures/security/consent.json`](../../tests/fixtures/security/consent.json), [`tests/fixtures/security/minimization.json`](../../tests/fixtures/security/minimization.json), [`tests/fixtures/security/retention.json`](../../tests/fixtures/security/retention.json), and [`tests/fixtures/security/deletion.json`](../../tests/fixtures/security/deletion.json).

## 4. Verification

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e16_wp21_st01_map_controls_to_offline_regression_fix.py docs/security/test_security_acceptance.py tests/contracts/test_e20_wp06_and_verify_release_decision_and_approval_matrix.py
```
