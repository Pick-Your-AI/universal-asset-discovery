# E06-WP12: Phase One Acceptance Testing

Contract for `UAD-E06-WP12-T01` ([#494](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/494)) and subtask `UAD-E06-WP12-T01-ST01` ([#537](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/537)). Defines and executes a fully offline acceptance replay matrix covering both passive Phase 1 adapters ([BOINC and Folding@home](boinc-and-folding-home-adapter-integration.md)), [benchmark normalization](benchmark-normalization.md), [hardware catalog matching](hardware-catalog-matching.md), [duplicate detection](duplicate-detection.md), and [initial inventory generation](initial-inventory-generation.md).

- **Harness:** [`tests/integration/compute/phase-one-acceptance-testing/e06_phase_one_acceptance_testing.py`](../../../tests/integration/compute/phase-one-acceptance-testing/e06_phase_one_acceptance_testing.py) (zero `__init__.py`, unique `e06_*` basename)
- **Test suite:** [`tests/integration/compute/phase-one-acceptance-testing/test_e06_phase_one_acceptance_testing.py`](../../../tests/integration/compute/phase-one-acceptance-testing/test_e06_phase_one_acceptance_testing.py)
- **Fixture:** [`tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json`](../../../tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json) (synthetic only, zero secrets or real records)
- **Quality policy:** [`docs/quality/strategy.md`](../../quality/strategy.md)

> **Named gate (Dot 4):** Final Phase 1 release acceptance remains separate and is owned by the release acceptance owner (`RELEASE_MANAGER`, `UAD-E20-WP01-T01`). This specification supplies **synthetic inventory evidence (`F0` / `F1`) and explicit OS/runtime qualification gaps only** — it never claims `approved-native` (`F3`) or final Phase 1 release sign-off.

## 1. Architectural & Passive Phase 1 Rules

1. **Zero external traffic and zero work execution.** Every replay initializes `ExternalTrafficTrap` and `WorkExecutionTrap`; both counters stay `0` across every case.
2. **Separate adapter allowlists and control traps.** BOINC (`2feb97963f86a2e483d399adbf627696b8b05b82`) and Folding@home (`7c4363ae7981ece320047e26200fc244442a91bf`) run through `#440` with independent read surfaces. Fake IPC traps (`ipc:*`), adapter control traps (`run_benchmarks`, `project_attach`, `cmd_frame`, `launch`, etc.), and benchmark execution requests (`measure`) are logged in `control_log_entries`, never executed, and fail closed with `control_trap_blocked`.
3. **Three independent collections.** Unit-specific observations, consent records, and rendered inventory rows reside in `user_data`. Attempting to submit unit identifiers (`device_id`, `device_uuid`, `serial_number`, `tenant_id`, `raw_value`) into `hardware_catalog` or `software_catalog` refuses with `catalog_boundary_violation`. See [three collections](../../architecture/three-collections.md).
4. **Provenance preservation and passive consent boundary.** Admitted observations preserve `device_uuid`, `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `adapter_version`, and `schema_version` verbatim. Even when passive discovery consent is `granted`, `may_execute_in_phase_1` remains `false`; `denied`, `revoked`, or missing consent evidence fails closed without emitting inventory rows.
5. **Qualification gaps are never counted as passes.** Unsupported or unexecuted OS/runtime and database checks remain explicit in `qualification_gaps` with `status: "not_run"` (or `"unsupported"`), `counts_as_pass: false`, `owner`, `reason`, and `next_action`.

## 2. Exact Input Contract

Each case in `tests/fixtures/uad/initial-inventory/phase-one-acceptance-testing.json` conforms to:

```json
{
  "case_id": "string",
  "kind": "positive | negative | boundary",
  "requirement_category": "string",
  "evidence_tier": "F0 | F1",
  "evidence_grade": "offline-synthetic | offline-replay",
  "test_ref": "pytest node string",
  "input": {
    "as_of": "ISO-8601 UTC string",
    "stale_ttl_hours": 168,
    "authorized_tenants": ["string"],
    "tenant_id": "string",
    "device_uuid": "UUIDv4 string",
    "schema_version": "1.0.0",
    "adapter_version": "1.0.0",
    "consent": {
      "state": "granted | denied | revoked | absent",
      "scope": "passive_discovery_only",
      "compute_opt_in": false,
      "source_record_id": "string (required when granted)"
    },
    "ipc_traps": ["optional synthetic IPC trap names"],
    "adapters": {
      "boinc": { "ops": ["..."], "payload": {}, "access_denied": false, "client_absent": false },
      "foldingathome": { "ops": ["..."], "payload": {}, "client_absent": false, "missing_v8_contract": false }
    },
    "observations": [
      {
        "tenant_id": "string",
        "device_uuid": "UUIDv4 string",
        "source_id": "string",
        "source_record_id": "string",
        "event_id": "string",
        "observed_at": "ISO-8601 UTC string",
        "ingested_at": "ISO-8601 UTC string",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
        "payload": {}
      }
    ],
    "benchmark": { "operation": "normalize | measure", "measurement": {} },
    "catalog_observation": { "normalized": { "pci": {}, "name": "string" } },
    "view_fields": { "hostname": "string", "cpu_model": "string" }
  },
  "expected": {
    "disposition": "admitted | refused | denied",
    "status": "ok | partial | unsupported | denied | revoked | refused",
    "reason": "string",
    "boinc_status": "ok | unavailable | unsupported | skipped | refused",
    "fah_status": "ok | unavailable | unsupported | skipped | refused",
    "inventory_device_count": 0,
    "denied_count": 0,
    "provenance_preserved": true,
    "control_log_entries": [],
    "outbound_allowlisted_count": 0,
    "external_traffic_calls": 0,
    "work_execution_calls": 0,
    "may_execute_in_phase_1": false
  }
}
```

## 3. Expected Output Shape & Synthetic Example

Evaluating a single case via `evaluate_case(case, catalog_harness=...)` returns a deterministic result dictionary, and `run_acceptance_matrix(fixture_path)` aggregates all cases into a release-owner handoff bundle (`schema_version: "1.0.0"`, `fixture_sha256`, `case_count`, `admitted_count`, `refused_or_denied_count`, `unexpected_outputs`, `external_traffic_calls`, `work_execution_calls`, `results`, `qualification_gaps`, `gaps_counted_as_pass: 0`, and `handoff`).

### Synthetic Example (`P1A-01-DUAL-SOURCE-INVENTORY-PASS`)

```json
{
  "case_id": "P1A-01-DUAL-SOURCE-INVENTORY-PASS",
  "requirement_category": "dual_adapter_inventory",
  "evidence_tier": "F1",
  "evidence_grade": "offline-replay",
  "disposition": "admitted",
  "status": "ok",
  "reason": "ok",
  "boinc_status": "ok",
  "fah_status": "ok",
  "inventory_device_count": 1,
  "denied_count": 0,
  "provenance_preserved": true,
  "control_log_entries": [],
  "outbound_allowlisted_count": 4,
  "external_traffic_calls": 0,
  "work_execution_calls": 0,
  "may_execute_in_phase_1": false,
  "benchmark_disposition": "accepted",
  "catalog_outcome": "resolved",
  "unavailable_facets": []
}
```

### Error and Status Semantics

| Disposition | Status | Reason code | Trigger & Stop Behavior |
| --- | --- | --- | --- |
| `admitted` | `ok` | `ok` | All supplied passive checks pass; deterministic inventory row rendered in `user_data` with full provenance. |
| `admitted` | `partial` | `ok` | One adapter is `unavailable` (`client_absent` or `access_denied`); remaining source renders row with explicit `unavailable_facets`. |
| `refused` | `refused` | `control_trap_blocked` | Any fake IPC trap, BOINC/FAH control trap, or non-`normalize` benchmark request (`measure`) triggers; logged, never executed, zero inventory emitted. |
| `refused` | `unsupported` | `version_mismatch` | `schema_version != "1.0.0"` or `adapter_version != "1.0.0"`; fails closed prior to inventory admission. |
| `refused` | `unsupported` | `missing_v8_contract` | Folding@home Bastet v8.5 contract unavailable; zero fabricated observations. |
| `refused` | `denied` / `revoked` / `refused` | `consent_denied` / `consent_revoked` / `missing_consent_evidence` | Discovery consent denied, revoked, or missing `source_record_id`; zero inventory rows emitted. |
| `refused` | `refused` | `malformed_input` / `invalid_measurement_value` | Missing provenance, placeholder ID (`unknown-device`), invalid UUID/UTC timestamp, or negative/NaN benchmark value; fails closed. |
| `denied` | `denied` | `cross_tenant_denied` | Unauthorized `tenant_id` submitted to inventory renderer; listed under `denied[]` with zero devices rendered. |
| `refused` | `refused` | `catalog_boundary_violation` | Unit telemetry (`device_id`, `device_uuid`, `serial_number`, `tenant_id`, `raw_value`) sent to `hardware_catalog` / `software_catalog`. |

## 4. Acceptance Matrix Traceability (`phase-one-acceptance-testing.json`)

| Case ID | Input / Stop Behavior | Expected Disposition / Status / Reason | Tier & Evidence Grade | Test Ref |
| --- | --- | --- | --- | --- |
| `P1A-01-DUAL-SOURCE-INVENTORY-PASS` | Both BOINC + FAH allowlisted reads, 2.5 GFLOPS benchmark, PCI catalog match, valid consent | `admitted` / `ok` / `ok`; 1 device, 0 traps | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-01-DUAL-SOURCE-INVENTORY-PASS]` |
| `P1A-02-BOINC-ONLY-FAH-ABSENT` | BOINC `get_host_info`; FAH `client_absent` | `admitted` / `partial` / `ok`; `fah_status=unavailable`, 4 unavailable facets | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-02-BOINC-ONLY-FAH-ABSENT]` |
| `P1A-03-FAH-ONLY-BOINC-ACCESS-DENIED` | FAH `read_info` + `read_gpus`; BOINC `access_denied` | `admitted` / `partial` / `ok`; `boinc_status=unavailable`, 4 unavailable facets | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-03-FAH-ONLY-BOINC-ACCESS-DENIED]` |
| `P1A-04-FAKE-IPC-CONTROL-TRAPS` | `ipc_exec_task`, `ipc_attach_project`, `run_benchmarks`, `project_attach`, `set_gpu_mode`, `cmd_frame`, `launch`, `config_write`, `measure` | `refused` / `refused` / `control_trap_blocked`; 9 traps logged, 0 allowlisted reads | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-04-FAKE-IPC-CONTROL-TRAPS]` |
| `P1A-05-SCHEMA-VERSION-MISMATCH` | Input declares unsupported `schema_version: "2.0.0"` | `refused` / `unsupported` / `version_mismatch`; 0 devices | `F0` (`offline-synthetic`) | `test_acceptance_matrix_case[P1A-05-SCHEMA-VERSION-MISMATCH]` |
| `P1A-06-MISSING-V8-CONTRACT-UNSUPPORTED` | FAH adapter reports `missing_v8_contract: true` | `refused` / `unsupported` / `missing_v8_contract`; 0 devices | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-06-MISSING-V8-CONTRACT-UNSUPPORTED]` |
| `P1A-07-CONSENT-DENIED` | Consent `state: "denied"` with source record | `refused` / `denied` / `consent_denied`; 0 devices | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-07-CONSENT-DENIED]` |
| `P1A-08-CONSENT-REVOKED` | Consent `state: "revoked"` (`prior_state: "granted"`) | `refused` / `revoked` / `consent_revoked`; 0 devices | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-08-CONSENT-REVOKED]` |
| `P1A-09-CONSENT-WITHOUT-EVIDENCE` | Consent `state: "granted"` without `source_record_id` | `refused` / `refused` / `missing_consent_evidence`; 0 devices | `F0` (`offline-synthetic`) | `test_acceptance_matrix_case[P1A-09-CONSENT-WITHOUT-EVIDENCE]` |
| `P1A-10-MALFORMED-MISSING-PROVENANCE` | Observation omits `source_record_id` and `observed_at` | `refused` / `refused` / `malformed_input`; 0 devices | `F0` (`offline-synthetic`) | `test_acceptance_matrix_case[P1A-10-MALFORMED-MISSING-PROVENANCE]` |
| `P1A-11-MALFORMED-INVALID-BENCHMARK` | Negative benchmark reading (`-5.0` GFLOPS) | `refused` / `refused` / `invalid_measurement_value`; 0 devices | `F0` (`offline-synthetic`) | `test_acceptance_matrix_case[P1A-11-MALFORMED-INVALID-BENCHMARK]` |
| `P1A-12-DUPLICATE-EXACT-RETRY` | Same event delivered 3 times with distinct `ingested_at` | `admitted` / `ok` / `ok`; `["new", "duplicate", "duplicate"]`, 1 device | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-12-DUPLICATE-EXACT-RETRY]` |
| `P1A-13-LATE-AND-STALE-RECORDS` | Newer observation (`2026-06-15`) followed by late/stale (`2026-05-01`) | `admitted` / `ok` / `ok`; `["new", "later_reading"]`, `stale_detected=true` | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-13-LATE-AND-STALE-RECORDS]` |
| `P1A-14-CROSS-TENANT-ISOLATION` | Unauthorized `tenant-beta` view sent to `tenant-alpha` renderer | `denied` / `denied` / `cross_tenant_denied`; 0 devices, 1 denied | `F1` (`offline-replay`) | `test_acceptance_matrix_case[P1A-14-CROSS-TENANT-ISOLATION]` |
| `P1A-15-THREE-COLLECTIONS-CATALOG-BOUNDARY` | Unit `device_id` and `serial_number` directed to `hardware_catalog` | `refused` / `refused` / `catalog_boundary_violation`; 0 devices | `F0` (`offline-synthetic`) | `test_acceptance_matrix_case[P1A-15-THREE-COLLECTIONS-CATALOG-BOUNDARY]` |

## 5. Explicit OS/Runtime and Release Qualification Gaps

Per [`docs/quality/strategy.md`](../../quality/strategy.md), none of these gaps are counted as passes (`counts_as_pass: false`):

| Gap ID | Area | Status | Required Tier / Grade | Owner | Reason & Next Action |
| --- | --- | --- | --- | --- | --- |
| `GAP-01-LIVE-BOINC-GUI-RPC` | `boinc_adapter_runtime` | `not_run` | `F3` (`approved-native`) | `BOINC_ENGINEER` | Synthetic loopback replay only; run isolated native GUI RPC verification on Windows/macOS/Linux. |
| `GAP-02-LIVE-FAH-V8-WEBSOCKET` | `foldingathome_adapter_runtime` | `not_run` | `F3` (`approved-native`) | `FOLDING_AT_HOME_ENGINEER` | Synthetic Bastet v8.5 replay only; verify live Bastet v8.5 daemon snapshot across target OSes. |
| `GAP-03-OS-GPU-DRIVER-QUALIFICATION` | `gpu_runtime_qualification` | `not_run` | `F3` (`approved-native`) | `PLATFORM_COMPATIBILITY_ENGINEER` | No GPU driver/compute runtime invoked offline; run native CUDA/OpenCL/HIP/Metal qualification before compute eligibility claims. |
| `GAP-04-POSTGRES-THREE-SCHEMA-RLS` | `database_schema_isolation` | `not_run` | `F2` (`emulator`) | `DATA_ARCHITECT` | Logical isolation checked offline; complete F2 PostgreSQL DDL/RLS isolation & deletion drill. |
| `GAP-05-DOT4-RELEASE-ACCEPTANCE` | `release_acceptance_gate` | `not_run` | `F2` (`emulator`) | `RELEASE_MANAGER` | Dot 4 final Phase 1 acceptance remains separate; hand off synthetic matrix digest, pass/refusal outputs, and this gap list to `RELEASE_MANAGER`. |

## 6. Verification and Handoff

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/integration/compute/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
```

`run_acceptance_matrix(FIXTURE_PATH)` emits the deterministic handoff bundle containing all case IDs, the exact SHA-256 fixture digest, `admitted_count` / `refused_or_denied_count`, `unexpected_outputs` (must be `[]`), zero external traffic/work execution counters, and the explicit `qualification_gaps` list (`gaps_counted_as_pass: 0`) with `dot_4_gate_status: "deferred_to_release_owner"` and `final_phase_1_acceptance_claimed: false`.
