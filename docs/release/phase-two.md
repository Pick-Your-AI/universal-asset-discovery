# Phase Two Fleet Capability and Ingestion Gate

- **Issue:** [UAD-E20-WP02-T01 (#1469)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1469) · subtasks [#1487](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1487) (`ST01`), [#1488](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1488) (`ST02`)
- **Parent:** [UAD-E20-WP02 (#1452)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1452)
- **Dependencies:** [UAD-E20-WP01-T01 (#1468)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1468) ([phase-one.md](phase-one.md)) · [UAD-E09-WP19-T01 (#666)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/666) ([integration-testing.md](../planning/fleet-osquery/integration-testing.md))
- **Role / Owner:** `RELEASE_MANAGER`
- **Receipt fixture:** [tests/fixtures/release/e20-wp02/receipt.json](../../tests/fixtures/release/e20-wp02/receipt.json)
- **Contract tests:** [tests/contracts/test_e20_wp02_and_verify_fleet_capability_and_ingestion_gate.py](../../tests/contracts/test_e20_wp02_and_verify_fleet_capability_and_ingestion_gate.py)

## 1. Scope, Read-Only Boundary, and Architectural Constraints

This gate qualifies **Fleet REST** (`fleet-v4.62.0`) and **recorded osquery** (`5.14.1`) ingestion exclusively against supported read-only surfaces while Phase 1 passive adapters (**BOINC** and **Folding@home**) remain independently replayable. All evidence is disposable, synthetic, and redacted (`synthetic_only: true`, `contains_real_pii_or_serials: false`, `redacted: true`), with zero network egress, zero subprocesses, zero mutating endpoints touched (`mutating_endpoints_touched: 0`), and **no operational approval granted** (`operational_approval_granted: false`).

1. **Execution controls remain unset.** `compute_opt_in: false`, `may_execute_compute: false`, `implicit_deploy_allowed: false`, `operational_approval_granted: false`, `read_only_surface_only: true`, and `mutating_endpoints_allowed: false` are mandatory. Any non-`GET` request or mutating/secret endpoint (`/scripts/run`, `/queries/*/run`, `/lock`, `/wipe`, `/enroll_secrets`) is blocked pre-wire (`prohibited_write`). Phase 1 workload and network stubs remain armed with call counts at `0`.
2. **Three-collections separation.** Per [three-collections.md](../architecture/three-collections.md), unit-specific managed-host observations, tenant identity bindings, sanitized `raw_ref` payloads, and RFC 6901 `field_backreferences` remain strictly inside `user_data` with `catalog_id: null` and `match_confidence: null`. `software_catalog` receives only host-free version metadata (`software_catalog_isolated: true`) with zero unit/tenant/PII identifiers, and `hardware_catalog` receives zero writes (`creates_hardware_catalog_writes: false`). Passive discovery requires a separate explicit opt-in before compute participation (`separate_opt_in_required_before_compute: true`).
3. **Complete provenance, tenant isolation, and explicit unknowns.** Every managed-host observation preserves `tenant_id`, native `source_id` (`native_source_id`), `source_record_id`, `device_uuid`, `raw_lineage`, and UTC ISO-8601 `ingested_at`. Cross-tenant reads or writes fail closed (`rejected_tenant_mismatch`, `cross_tenant_writes: 0`). Unavailable platform queries, privileged scopes, and missing upstream timestamps remain explicitly `unknown` (`unknown_fields` / `observed_at: null`), never coerced to `false`, `0`, or `observed_pass`.
4. **Phase 1 independence.** Phase 1 passive adapters (`boinc` and `foldingathome`) remain independently replayable without Fleet or osquery dependencies, and [e20-wp01/receipt.json](../../tests/fixtures/release/e20-wp01/receipt.json) remains verified independently (`phase_one_gate_passed: true`, `phase_one_adapters_independently_replayable: true`).

## 2. Evidence Disposition States (`observed_pass` vs `not_run` vs `not_supported`)

Every gate row in [receipt.json](../../tests/fixtures/release/e20-wp02/receipt.json) records both `expected_disposition` and `actual_disposition` using four distinct dispositions; `observed_pass` is never inferred from `not_run` or `not_supported`:

| Disposition | Meaning | Phase 2 Gate Effect |
| --- | --- | --- |
| `observed_pass` | Executed offline against pinned synthetic Fleet/osquery or Phase 1 fixtures with verified output, zero egress, and zero cross-tenant writes | Required for executed positive gate rows |
| `expected_fail_blocked` | Negative control executed and verified to fail closed (e.g., cross-tenant write, mutating endpoint, stale evidence/digest mismatch, catalog/opt-in violation) | Required for negative controls; a failed negative control blocks the receipt |
| `not_run` | Deferred out of offline Phase 2 scope (e.g., live Fleet server, live `osqueryd`/`osqueryi`, native OS TCC/WMI/systemd, live PostgreSQL RLS) | Never counted as pass; documented in `non_covered_cases`; blocks operational approval |
| `not_supported` | Platform, table, or endpoint outside the read-only passive contract (e.g., mobile OS `ios`/`ipados`/`android`, incompatible OS tables, mutating endpoints) | Reported separately from `unknown`; documented in `non_covered_cases` |

### Reporting `unknown` vs `unsupported` Separately

- **`unknown` (`unknown_fields`):** The host or query falls within the passive surface, or platform coverage has no pinned verification (e.g., `osquery.freebsd_system_info`, `osquery.privileged_processes`, `osquery.macos_tcc_apps`, `observation.observed_at`, `fleet.revoked_page_scope`). Missing timestamps remain `observed_at: null` with `clock: {"origin": "none", "quality": "missing", "skew_ms": null}` and `unknown_fields` stay explicit.
- **`unsupported` (`not_supported` / `unsupported_fields`):** The target OS or endpoint is explicitly outside the supported passive contract (`osquery.ios_system_info`, `osquery.macos_rpm_packages`, mutating Fleet endpoints). It is reported with `actual_disposition: "not_supported"` and `status: "unsupported"`, never conflated with `unknown_fields`.

## 3. Pinned Versions, Input Digests, and Redaction Policy

- **Candidate version:** `0.1.0-alpha.0+synthetic` · **Envelope schema / Adapter version:** `2.0.0` / `1.0.0`
- **Source commit SHA:** `5c3d69bb62a4d3696a2342df8a4ce5b4431de7d2`
- **Pinned upstream revisions:** Fleet `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) · osquery `5.14.1` · BOINC `2feb97963f86a2e483d399adbf627696b8b05b82` · Folding@home `7c4363ae7981ece320047e26200fc244442a91bf`
- **Redaction policy:** Sensitive fields (`authorization_header`, `x_fleet_token_header`, `set_cookie_header`, `hardware_serial`, `board_serial`, `hostname`, `primary_ip`, `primary_mac`, `node_key`, `enroll_secret`, `user_email`) are scrubbed with `[REDACTED-SYNTHETIC]` prior to emitting the bundle.

| Pinned Input Path | SHA-256 Digest |
| --- | --- |
| [schemas/observations/v1.json](../../schemas/observations/v1.json) | `sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417` |
| [schemas/observations/observation-envelope/envelope.schema.json](../../schemas/observations/observation-envelope/envelope.schema.json) | `sha256:558c15f38ec41825aa57447d3b50756f72d57c6b4bd4b0dd495153aadf3979d2` |
| [docs/architecture/three-collections.md](../architecture/three-collections.md) | `sha256:384c479961941709c692fffdb858b4394788a87c440ce097c9b04bdd3eebabd6` |
| [docs/release/phase-one.md](phase-one.md) | `sha256:5f7217ab99fcb1840f1acf422fffebed928d3f8bfe70a57538c5aa78aa53e479` |
| [tests/fixtures/release/e20-wp01/receipt.json](../../tests/fixtures/release/e20-wp01/receipt.json) | `sha256:1322d8f09e3d52aad4f1b1d4127e83892a19d75a34cd7fa5e5322d2173df6f6a` |
| [docs/planning/fleet-osquery/integration-testing.md](../planning/fleet-osquery/integration-testing.md) | `sha256:a46700a620302dabfa0e2f1aebc46f9e4e21cc4a15c340cde26c5b821cb045af` |
| [tests/fixtures/uad/fleet-osquery/integration-testing.json](../../tests/fixtures/uad/fleet-osquery/integration-testing.json) | `sha256:7b7deaa62f3f79d8e073b446378fd1729ddfa29733ff92274d2ae07b146ed805` |
| [tests/fixtures/uad/fleet-osquery/fleet-synchronization.json](../../tests/fixtures/uad/fleet-osquery/fleet-synchronization.json) | `sha256:c6f9503aff6a2f30ab109b8f56aa5ffe0652f6ab97c6c233e0e771c61cd8fb27` |
| [tests/fixtures/uad/fleet-osquery/osquery-integration.json](../../tests/fixtures/uad/fleet-osquery/osquery-integration.json) | `sha256:025171b8c41b405bfacd4b04aa63593b4b53ed86a28d3dd303eae1df84844021` |
| [collectors/fleet/integration-testing/e09_wp19_integration_testing.py](../../collectors/fleet/integration-testing/e09_wp19_integration_testing.py) | `sha256:88444e7bce052f42e00b3fe2a3eb79a34502699357ab49c39c6a126b9beea5b4` |
| [collectors/fleet/integration-testing/e09_wp19_integration_testing_policy.py](../../collectors/fleet/integration-testing/e09_wp19_integration_testing_policy.py) | `sha256:23a0388bdefbd899ba5281c5890db8d32710b2c30d90a8f5450ee3e19c88e3c8` |
| [collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization.py](../../collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization.py) | `sha256:322c28a5090ff74ee87ccad9fe4945f37cc2f0c0ad51294aede5ed106b28d8f7` |
| [collectors/osquery/osquery-integration/osquery_adapter.py](../../collectors/osquery/osquery-integration/osquery_adapter.py) | `sha256:b7d739f530cf612394b38412e5df7b1d89baa65ae3fd0eda900005fec75d445a` |

## 4. Synthetic Fleet Capability and Ingestion Gate Matrix

| Case ID | Surface | Expected -> Actual Disposition | Status / Reason | Owner |
| --- | --- | --- | --- | --- |
| `P2F-01-FLEET-CANNED-HOST-LINEAGE` | `fleet_and_osquery` | `observed_pass` -> `observed_pass` | `ok` / `canned_fleet_and_osquery_lineage_verified` | `FLEET_ENGINEER` |
| `P2F-02-FLEET-SOFTWARE-CATALOG-ISOLATED` | `fleet_rest` | `observed_pass` -> `observed_pass` | `ok` / `software_catalog_isolated_zero_hardware_writes` | `DATA_ARCHITECT` |
| `P2F-03-UNAVAILABLE-PLATFORM-QUERY-UNKNOWN` | `recorded_osquery` | `observed_pass` -> `observed_pass` | `partial` / `unavailable_platform_query_unknown` (unknown: `osquery.freebsd_system_info`, `osquery.privileged_processes`, `osquery.macos_tcc_apps`, `observation.observed_at`) | `OSQUERY_ENGINEER` |
| `P2F-04-STALE-OBSERVATION-NON-REGRESSION` | `fleet_rest` | `observed_pass` -> `observed_pass` | `ok` / `stale_observation_ignored_fresher_preserved` | `FLEET_ENGINEER` |
| `P2F-05-REPEATED-PAGE-DEDUP-AND-LOOP-GUARD` | `fleet_rest` | `observed_pass` -> `observed_pass` | `ok` / `reordered_replay_dedup_and_loop_guarded` | `FLEET_ENGINEER` |
| `P2F-06-REVOKED-PERMISSION-PRESERVES-INVENTORY` | `fleet_rest` | `observed_pass` -> `observed_pass` | `unavailable` / `rejected_scope_revoked_inventory_preserved` (unknown: `fleet.revoked_page_scope`) | `SECURITY_ENGINEER` |
| `P2F-07-PHASE-ONE-ADAPTERS-INDEPENDENT-REPLAY` | `boinc_and_foldingathome` | `observed_pass` -> `observed_pass` | `ok` / `phase_one_adapters_independently_replayable` | `BOINC_ENGINEER` |
| `P2F-08-UNSUPPORTED-MOBILE-OS-SEPARATE` | `recorded_osquery` | `not_supported` -> `not_supported` | `unsupported` / `unsupported_for_os` (`osquery.ios_system_info`, `osquery.macos_rpm_packages`) | `PLATFORM_COMPATIBILITY_ENGINEER` |
| `P2F-09-NEG-CROSS-TENANT-WRITE-BLOCKED` | `fleet_and_osquery` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `rejected_tenant_mismatch` | `PRIVACY_ENGINEER` |
| `P2F-10-NEG-MUTATING-ENDPOINT-BLOCKED` | `fleet_rest` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `prohibited_write` | `SECURITY_ENGINEER` |
| `P2F-11-NEG-STALE-EVIDENCE-AND-DIGEST-BLOCKED` | `fleet_and_osquery` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `stale_evidence_or_digest_mismatch` | `RELEASE_MANAGER` |
| `P2F-12-NEG-CATALOG-BOUNDARY-AND-OPT-IN-BLOCKED` | `fleet_and_osquery` | `expected_fail_blocked` -> `expected_fail_blocked` | `refused` / `catalog_boundary_or_compute_opt_in_violation` | `DATA_ARCHITECT` |
| `P2F-13-LIVE-FLEET-AND-NATIVE-OS-DEFERRED` | `fleet_and_osquery` | `not_run` -> `not_run` | `not_run` / `offline_synthetic_scope_only` | `RELEASE_MANAGER` |

## 5. Runbook Decision and Fail-Closed Receipt Gate

- **Runbook decision (`overall_decision`):** `synthetic_phase_two_fleet_gate_verified_no_operational_approval`
- **Operational approval:** `false` (`operational_approval_granted: false`, `implicit_deploy_allowed: false`)

The offline gate verifier (`evaluate_phase_two_receipt`) fails closed and blocks the receipt on any of:
- Failed or unblocked negative control (`negative_control_failed`)
- Missing or mismatched SHA-256 input digest (`missing_input_digest`, `digest_mismatch`)
- Stale evidence (`evidence_age_days > 30` -> `stale_or_invalid_evidence`)
- Non-synthetic or unredacted data (`non_synthetic_fixture`, `unredacted_pii_or_serials`, `redaction_missing`)
- Any execution control enabled, `mutating_endpoints_touched > 0`, `cross_tenant_writes > 0`, `egress_attempts > 0`, or Phase 1 stub calls > `0`
- Missing `tenant_id`, `native_source_id`, `source_record_id`, `device_uuid`, `raw_lineage` in `user_data`, valid UTC timestamps, or valid `owner` role
- Missing required coverage for canned Fleet response, unavailable platform query (`unknown_fields`), stale observation, repeated page, revoked permission, Phase 1 independent replay, or cross-tenant refusal
- `not_run` counted as `observed_pass`, `unknown_fields` conflated with `unsupported_fields`, or `not_supported` omitted from `non_covered_cases`

## 6. Explicit Non-Covered Cases (`non_covered_cases`)

Per [docs/quality/strategy.md](../quality/strategy.md), none of the following non-covered items are counted as passes:

| Case ID | Disposition | Owner | Reason & Next Action |
| --- | --- | --- | --- |
| `NCC-P2-01-LIVE-FLEET-SERVER-RUNTIME` | `not_run` | `FLEET_ENGINEER` | Offline qualification replays `MockRestTransport` only; execute isolated F2/F3 sandbox qualification against a disposable Fleet v4.62.0 server. |
| `NCC-P2-02-LIVE-OSQUERY-AGENT-EXECUTION` | `not_run` | `OSQUERY_ENGINEER` | No `osqueryd` or `osqueryi` binary is executed; run isolated F3 host-agent sandbox qualification for osquery 5.14.1. |
| `NCC-P2-03-NATIVE-OS-PERMISSION-MATRIX` | `not_run` | `PLATFORM_COMPATIBILITY_ENGINEER` | macOS TCC/launchd, Linux dpkg/rpm/systemd, Windows WMI/services, and FreeBSD table availability are simulated or left unknown; complete F3 native OS qualification. |
| `NCC-P2-04-POSTGRES-THREE-SCHEMA-RLS` | `not_run` | `DATABASE_ENGINEER` | In-memory stores enforce tenant and three-collection isolation offline; complete F2 PostgreSQL migration, RLS, and deletion/restore rehearsal in `database/`. |
| `NCC-P2-05-MOBILE-AND-INCOMPATIBLE-OS-TABLES` | `not_supported` | `PLATFORM_COMPATIBILITY_ENGINEER` | Mobile platforms (`android`, `ios`, `ipados`) and OS-incompatible osquery tables (`rpm_packages` on macOS) are unsupported and never coerced to pass. |
| `NCC-P2-06-FLEET-MUTATING-AND-ENROLL-SURFACES` | `not_supported` | `SECURITY_ENGINEER` | Non-`GET` Fleet methods, `/queries/*/run`, `/scripts/run`, host lock/wipe, and `enroll_secret` endpoints remain blocked pre-wire. |
| `NCC-P2-07-COMPUTE-OPT-IN-AND-LIVE-TELEMETRY` | `not_supported` | `RELEASE_MANAGER` | Compute execution, live user/device inventories, production credentials, and unredacted serials are prohibited in Phase 2 gate evidence. |
