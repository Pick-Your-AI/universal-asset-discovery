# Hardware inventory

Status: versioned contract and recorded replay harness for `UAD-E09-WP06-T01` ([#653](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/653)) and fixture subtask `UAD-E09-WP06-T01-ST01` ([#675](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/675)). Parent `UAD-E09-WP06` ([#632](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/632)); depends on `UAD-E09-WP03-T01` ([#650](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/650)), `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)), and `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)).

This deliverable is **Phase 2**, operating strictly after the **Phase 1 passive inventory gate**. It extracts allowed hardware product facts with typed units from synthetic **mock Fleet REST** responses (`fleet-v4.62.0`) and **recorded osquery** evidence (`5.14.1`), separates allowed product identifiers from prohibited raw asset identifiers, maps host results to a validated `device_uuid` or `quarantine`, and links facts to lineaged `user_data` observations without creating new global products in `hardware_catalog`. No live Fleet endpoint is contacted, no osquery runtime is executed, no host scan or privilege escalation is performed, and no compute workload is started (`ADR 0002`).

## 1. Scope, upstream pins, and license separation

| Item | Pin | Evidence / Location | License / Notice |
| --- | --- | --- | --- |
| Fleet | `fleet-v4.62.0` (`0105dc68e6d702a911db54f99206d0dfff8f0d3f`) | [Fleet REST API](https://fleetdm.com/docs/api/rest-api), `docs/REST API/rest-api.md` | `MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary` (`selected_route: null`) |
| osquery | `5.14.1` | [osquery specs](https://github.com/osquery/osquery/tree/5.14.1/specs), [schema](https://osquery.io/schema/) | `Apache-2.0 OR GPL-2.0-only` (`selected_route: null`) |
| Implementation | `collectors/fleet/hardware-inventory` | `e09_wp06_hardware_inventory.py`, `e09_wp06_hardware_inventory_policy.py` | `MIT` (original UAD code; `vendored_upstream_source: false`) |
| Notice | `collectors/fleet/hardware-inventory/NOTICE.md` | License separation record | `selected_route: null` |
| Fixture | `tests/fixtures/uad/fleet-osquery/hardware-inventory.json` | Synthetic recorded contract cases (`#675`) | Synthetic only |
| Tests | `collectors/fleet/hardware-inventory/test_e09_wp06_hardware_inventory.py` | Offline stdlib pytest suite | Synthetic only |

## 2. Phase 2 gate, tenant scope, and capability boundary

1. **Phase 1 passive inventory gate (`phase1_gate_passed`).** Must be `true`; otherwise collection fails closed pre-wire with `rejected_gate_not_met`.
2. **Tenant approval and scope (`tenant_approved`, `tenant_id`, `org_id`, `allowed_team_ids`).** `tenant_approved` must be `true` (`rejected_not_approved`). Fleet `/me` must match `tenant_id` and `org_id` and confirm `api_only: true` with `observer` or `observer_plus`; host `team_id` must fall within `allowed_team_ids` when configured (`rejected_org_scope`).
3. **Read-only transport and SQL boundary.**
   - **`fleet-mock-rest` / `hybrid-recorded`**: `GET` only against `/api/v1/fleet/hosts`, `/api/v1/fleet/hosts/{id}`, or `/api/v1/fleet/teams`. Non-`GET` methods and write/enroll/live-query/script/secret paths fail closed pre-wire with `prohibited_write`. HTTP `401` -> `rejected_auth`, `402` -> `rejected_edition_gated`, `403` -> `rejected_permission`, `3xx` -> `rejected_redirect`, `429`/`5xx` -> `retryable_rate_limited` / `retryable_upstream_error`.
   - **`osquery-recorded`**: single-statement `SELECT <bare_columns> FROM <table> [LIMIT n]` (`1 <= n <= 100`) over `system_info`, `cpu_info`, or `pci_devices`. Comments, wildcards (`*`), `JOIN`, `UNION`, `WHERE`, subqueries, multi-statements, DML/DDL, or unlisted tables fail closed with `rejected_query_shape`.
4. **Version, edition, OS, and permission gates.**
   - `pci_devices` is verified on `linux` and `macos` only; on `windows` it fails closed as `unsupported_for_os`. Mobile OSes (`android`, `ios`, `ipados`) return `unsupported_for_os`; unverified OSes (`freebsd`, etc.) or `null` OS return `not-yet-verified`.
   - `npu_accelerators` (`min_version: 5.16.0`, `verified_at_pin: false`) returns `version_gated` at pin `5.14.1`.
   - Fleet `team_id` filters on `free` edition return `rejected_edition_gated`.
   - OS TCC/privilege errors return `os_permission_limited`; Fleet `403` returns `rejected_permission`.

### Capability surface

Generated from `e09_wp06_hardware_inventory_policy.render_capability_table()`:

<!-- BEGIN CAPABILITY TABLE -->
| id | source | surface | OSes | editions | permission | min version | verified at pin |
|---|---|---|---|---|---|---|---|
| `fleet-host-detail` | fleet-mock-rest | `/api/v1/fleet/hosts/{id}` | linux, macos, windows | free, premium | observer | `4.62.0` | yes |
| `fleet-hosts-list` | fleet-mock-rest | `/api/v1/fleet/hosts` | linux, macos, windows | free, premium | observer | `4.62.0` | yes |
| `fleet-teams-scope` | fleet-mock-rest | `/api/v1/fleet/teams` | linux, macos, windows | premium | observer | `4.62.0` | yes |
| `osquery-system-info` | osquery-recorded | `system_info` | linux, macos, windows | n/a | unprivileged | `5.14.1` | yes |
| `osquery-cpu-info` | osquery-recorded | `cpu_info` | linux, macos, windows | n/a | unprivileged | `5.14.1` | yes |
| `osquery-pci-devices` | osquery-recorded | `pci_devices` | linux, macos | n/a | unprivileged | `5.14.1` | yes |
| `osquery-npu-accelerators` | osquery-recorded | `npu_accelerators` | linux, macos, windows | n/a | unprivileged | `5.16.0` | no (version-gated) |
<!-- END CAPABILITY TABLE -->

## 3. Typed units, prohibited identifier exclusion, and three-collection separation

1. **Typed hardware units (`HARDWARE_FIELD_SPECS`).**
   - Integer fields enforce explicit units and reject booleans, negative numbers, and non-numeric strings without silent coercion: `memory.bytes` (`bytes`), `cpu.physical_cores` (`cores`), `cpu.logical_cores` (`cores`), `cpu.sockets` (`sockets`), `cpu.address_width_bits` (`bits`), and `cpu.max_clock_speed_mhz` (`MHz`).
   - PCI identifiers (`pci.vendor_id`, `pci.model_id`, `pci.class_id`, etc.) normalize to lowercase `0x[0-9a-f]{4}`.
   - Missing, `null`, and SMBIOS sentinel strings (`"To Be Filled By O.E.M."`, `"Not Specified"`, `"Unknown"`, etc.) remain explicit (`value: null`, `verification_state: "unknown"`, `field_status: "missing" | "null" | "sentinel"`).
   - Passive collector facts carry `verification_state: "unverified"` (never fabricated as verified) or `"conflicting"` when a SKU mismatch is detected.
2. **Prohibited raw asset identifiers excluded before persistence.**
   - SQL requests naming `hardware_serial`, `board_serial`, `cpu_serial`, `serial_number`, etc. fail closed pre-replay as `rejected_restricted_column`.
   - Any prohibited serial, asset tag, MAC/IP address, hostname, or secret field present inside a recorded Fleet or osquery payload (`hardware_serial`, `board_serial`, `asset_tag`, `primary_mac`, `primary_ip`, `hostname`, `token`, etc.) is stripped **before persistence**. Only the excluded column **names** appear in `excluded_columns`; their values never enter `facts`, `product_identifiers`, `user_data` observations, or `detail`.
3. **Device UUID mapping vs. quarantine, and zero global product creation.**
   - Every host result maps through `_resolve_device_mapping` using tenant-scoped host UUIDs (`host.uuid` / `system_info.uuid` / `device_host_uuid`) and optional `device_registry`. Missing, sentinel (`00000000-0000-0000-0000-000000000000`), malformed, or unregistered host UUIDs are **quarantined** (`disposition: "quarantined"`, `mapping_status: "quarantined"`, `device_uuid: null`); UUIDs are never synthesized from serials or hostnames.
   - SKU/model conflicts (`sku_catalog` mismatch or cross-source Fleet vs. osquery disagreement) quarantine the conflict (`disposition: "quarantined"`, `quarantine_reason: "sku_mismatch"`, `quality.state: "conflicting"`).
   - `build_persistence_bundle` routes all observations and quarantine records strictly to `user_data` (`catalog_id: null`, `match_confidence: null`, `hardware_catalog_writes: []`, `creates_global_product: false`).

## 4. Exact input contract (`hardware-inventory.json`)

`e09_wp06_hardware_inventory.validate_fixture` enforces this contract fail-closed (`HardwareInventoryError` on unknown fields, version/pin/capability drift, duplicate case IDs, `creates_global_product != false`, or missing required replay tags):

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `synthetic` | boolean | must be `true` |
| `description` | string | non-empty synthetic fixture description |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `license` | object | `fleet` and `osquery` objects with `selected_route: null` and `vendored_upstream_source: false` |
| `capabilities` | object | must equal `e09_wp06_hardware_inventory_policy.capabilities()` |
| `sku_catalog` | object | synthetic SKU -> `{"vendor": str, "model": str}` map for SKU conflict detection |
| `cases` | array | non-empty list of unique kebab-case `id` cases covering all `REQUIRED_TAGS` |
| `cases[].kind` | string | `fleet-mock-rest`, `osquery-recorded`, or `hybrid-recorded` |
| `cases[].config` | object | `tenant_id`, `org_id`, `source_id`, `observed_at`, `os`, `phase1_gate_passed`, `tenant_approved`, plus source-specific pins/origin flags |
| `cases[].credentials` | object (optional) | `{"token": <synthetic placeholder>}` for Fleet cases |
| `cases[].device_registry` | object (optional) | tenant-scoped `host_uuid -> device_uuid` mapping table |
| `cases[].request` | object | `{method, path, query?}` for Fleet or `{format, query}` for osquery |
| `cases[].recorded` | any | mock REST response queues (`responses`, optional `secondary_osquery_row`) or recorded osquery payload |
| `cases[].expected` | object | exact `{disposition, mapping_status, quarantine_reason, facts, missing_fields, incompatible_fields, excluded_columns, creates_global_product: false}` |
| `cases[].tags` | array | controlled tags covering `allowed`, `missing-cpu-model`, `sku-mismatch`, `partial-hardware`, `serial-column-excluded`, `device-quarantine`, `phase1-gate`, `scope-mismatch`, `edition-gate`, `os-gate`, `permission-denied`, `version-gate`, `prohibited-write`, `disallowed-shape`, `restricted-column` |

## 5. Expected output shape

- `collect(case, sku_catalog=..., transport=...)` returns `HardwareInventoryResult(case_id, kind, source, disposition, mapping_status, device_uuid, quarantine_reason, quarantine_record, facts, product_identifiers, missing_fields, incompatible_fields, excluded_columns, sku_conflict, source_lineage, creates_global_product, requests_made, detail)`.
- `build_observation(result, observation_id=..., ingested_at=...)` returns a `schemas/observations/v1.json` envelope (`collection: "user_data"`, `catalog_id: null`, `match_confidence: null`, `quality.state` in `{"observed", "partial", "unknown", "conflicting"}`). Refused dispositions or unmapped quarantined hosts (`device_uuid: null`) raise `HardwareInventoryError`.
- `build_persistence_bundle(result, observation_id=..., ingested_at=...)` returns `{user_data_observations, user_data_quarantine, hardware_catalog_writes: [], creates_global_product: false}`.
- `replay_report(fixture_path)` returns `ReplayReport(fixture_path, fixture_sha256, case_count, passed_count, failed_count, case_outcomes, all_passed)`.

## 6. Replay cases

Generated from `tests/fixtures/uad/fleet-osquery/hardware-inventory.json` via `render_case_table`:

<!-- BEGIN CASE TABLE -->
| case | kind | OS | expected disposition | mapping status | quarantine reason | excluded columns |
|---|---|---|---|---|---|---|
| `fleet-host-detail-linux-accepted` | fleet-mock-rest | linux | `accepted` | `mapped` | `none` | none |
| `osquery-system-info-macos-accepted` | osquery-recorded | macos | `accepted` | `mapped` | `none` | none |
| `osquery-cpu-info-windows-accepted` | osquery-recorded | windows | `accepted` | `mapped` | `none` | none |
| `osquery-pci-devices-linux-accepted` | osquery-recorded | linux | `accepted` | `mapped` | `none` | none |
| `missing-cpu-model-osquery` | osquery-recorded | linux | `accepted_partial` | `mapped` | `none` | none |
| `missing-cpu-model-fleet` | fleet-mock-rest | macos | `accepted_partial` | `mapped` | `none` | none |
| `sku-mismatch-quarantined` | hybrid-recorded | linux | `quarantined` | `mapped` | `sku_mismatch` | none |
| `partial-hardware-incompatible-and-omitted` | osquery-recorded | windows | `accepted_partial` | `mapped` | `none` | none |
| `serial-column-excluded-before-persistence` | fleet-mock-rest | linux | `accepted_partial` | `mapped` | `none` | `asset_tag`, `board_serial`, `hardware_serial`, `hostname`, `primary_ip`, `primary_mac` |
| `serial-column-sql-rejected` | osquery-recorded | linux | `rejected_restricted_column` | `not_mapped` | `none` | none |
| `missing-device-uuid-quarantined` | fleet-mock-rest | linux | `quarantined` | `quarantined` | `invalid_device_uuid` | `hostname` |
| `phase1-gate-not-passed` | fleet-mock-rest | linux | `rejected_gate_not_met` | `not_mapped` | `none` | none |
| `scope-mismatch-tenant-org` | fleet-mock-rest | linux | `rejected_org_scope` | `not_mapped` | `none` | none |
| `scope-mismatch-team` | fleet-mock-rest | linux | `rejected_org_scope` | `not_mapped` | `none` | none |
| `edition-gated-free-team-filter` | fleet-mock-rest | linux | `rejected_edition_gated` | `not_mapped` | `none` | none |
| `os-gated-pci-devices-windows` | osquery-recorded | windows | `unsupported_for_os` | `not_mapped` | `none` | none |
| `os-unverified-freebsd` | osquery-recorded | freebsd | `not-yet-verified` | `not_mapped` | `none` | none |
| `permission-denied-403` | fleet-mock-rest | macos | `rejected_permission` | `not_mapped` | `none` | none |
| `permission-denied-osquery-tcc` | osquery-recorded | macos | `os_permission_limited` | `not_mapped` | `none` | none |
| `version-gated-npu-table` | osquery-recorded | linux | `version_gated` | `not_mapped` | `none` | none |
| `prohibited-write-fleet-post` | fleet-mock-rest | linux | `prohibited_write` | `not_mapped` | `none` | none |
| `disallowed-sql-wildcard` | osquery-recorded | linux | `rejected_query_shape` | `not_mapped` | `none` | none |
| `empty-hardware-result` | osquery-recorded | linux | `accepted_empty` | `mapped` | `none` | none |
| `malformed-recorded-payload` | osquery-recorded | linux | `rejected_unexpected_result` | `not_mapped` | `none` | none |
<!-- END CASE TABLE -->

## 7. Fixture digest and local verification

<!-- BEGIN FIXTURE DIGEST -->
sha256: c7898b4db71457b746986f32c4bd6f081aac6cbbfbe75e2c88c51fa5bf591d29
<!-- END FIXTURE DIGEST -->

Verify locally (offline, stdlib-only):

```text
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q collectors/fleet/hardware-inventory/
python3 -B /tmp/uad-preflight-audit.py . main
```

## 8. Deferred and unverified items

- Live Fleet REST calls and live osquery execution (all verification uses recorded synthetic fixtures only).
- `npu_accelerators` (`osquery >= 5.16.0`), which stays explicitly `version_gated` at pin `5.14.1`.
- FreeBSD, BSD variants, and mobile platforms (`project/platform-matrix.yaml` remains `not-yet-verified`).
