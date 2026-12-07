# E11-18: Owner-Authorized Read-Only SNMPv3 MIB Collector Contract

Contract for `UAD-E11-WP18-T01` ([#841](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/841)).
Parent: `UAD-E11-WP18` ([#821](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/821)) · upstream dependency `UAD-E11-WP17-T01` ([#788](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/788), [`e11-17-network-import.md`](e11-17-network-import.md)) · subtasks `UAD-E11-WP18-T01-ST01` ([#861](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/861)), `UAD-E11-WP18-T01-ST02` ([#862](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/862)).

Defines how `collectors/network/snmp/` maps owner-authorized read-only SNMPv3 `authPriv` MIB observations from an offline test transport into `user_data` observation envelopes and unit-free `hardware_catalog` / `software_catalog` projections while forbidding sets, sweeps, unapproved OIDs, unauthorized endpoints, and secret fields.

- Implementation: `collectors/network/snmp/e11_wp18_snmp_collector.py` (Python 3.12+ standard library only)
- Synthetic fixtures: `tests/fixtures/uad/e11/network/snmp/cases.json` and `tests/fixtures/uad/e11/network/snmp/expected_baseline_output.json`
- Contract suite: `tests/contracts/test_e11_wp18_map_owner_authorized_read_only_s.py`

## 1. Pinned RFC References and Honesty Boundary

| Topic | Pinned reference (checked 2026-12-07 UTC) |
| --- | --- |
| Interface MIB (`ifPhysAddress`) | https://www.rfc-editor.org/rfc/rfc1213 |
| Protocol operations (`GetRequest`, `GetNext`, `GetBulk`, `noSuchObject`) | https://www.rfc-editor.org/rfc/rfc1905 |
| Host Resources MIB (`hrDeviceTable`, `hrSWInstalledTable`) | https://www.rfc-editor.org/rfc/rfc2790 |
| SNMPv3 Architecture | https://www.rfc-editor.org/rfc/rfc3410 |
| SNMPv3 User-based Security Model (`authPriv`) | https://www.rfc-editor.org/rfc/rfc3414 |
| View-based Access Control Model | https://www.rfc-editor.org/rfc/rfc3415 |
| SNMPv2 Protocol Operations (`noSuchObject`, `noSuchInstance`, `endOfMibView`) | https://www.rfc-editor.org/rfc/rfc3416 |
| MIB-II System Group (`sysDescr`, `sysObjectID`, `sysName`, `sysServices`) | https://www.rfc-editor.org/rfc/rfc3418 |
| Entity MIB (`entPhysicalTable`) | https://www.rfc-editor.org/rfc/rfc4133 |

`project/platform-matrix.yaml` marks `Network devices` as `not-yet-verified` with `evidence: null`. This offline contract exercises synthetic mocked test-transport observations only and does not promote `project/platform-matrix.yaml` without authorized lab/hardware evidence.

## 2. Owner-Authorized Endpoint and Zero-Sweep Boundary

The collector performs zero real network I/O, zero socket calls, and zero subprocess invocations. Every query passes through an injected `SnmpTransportProtocol` / `MockSnmpTransport` test transport and is gated pre-transport:

- **Configured device allowlist:** `endpoint`, `device_id`, optional `source_id`, and optional `credential_ref` must match an entry in `configured_devices` with `owner_authorized: true`. Unconfigured or unapproved endpoints fail closed BEFORE calling transport (`unauthorized_endpoint`, `status: "unauthorized"`, `transport_called: false`).
- **No sweeps or ranges:** CIDR masks (`/`), wildcards (`*`), IP ranges (`-`), broadcast/unspecified addresses, bounded-count overflow (`> 64` OIDs), and scan/sweep keys (`scan_ranges`, `target_ranges`, `sweep`, `cidr`, `subnet`, `ip_range`, `probe`, `discovery_scan`, `auto_discover`, `scan_network`, `active_probe`, `broadcast`) fail closed BEFORE calling transport (`sweep_disallowed`, `status: "rejected"`).

## 3. SNMPv3 `authPriv` Read-Only and Zero-Secret Boundary

| Check | Disposition |
| --- | --- |
| `protocol.name != "snmp"` | `invalid_value` (pre-transport) |
| `protocol.version != 3` (SNMPv1 / SNMPv2c) | `insecure_transport` (pre-transport) |
| `protocol.security_level != "authPriv"` (`noAuthNoPriv`, `authNoPriv`) | `insecure_security_level` (pre-transport) |
| `protocol.operation` in `set` / `snmpset` / `inform` / `trap` / `write` | `non_read_only_operation` (pre-transport) |
| `protocol.operation` in `get` / `getnext` / `getbulk` / `walk` | accepted |
| `protocol.credential_ref` missing/empty | `missing_field` (pre-transport) |
| Compute/control keys (`compute_opt_in`, `start_compute`, `attach_project`, `workload`, `benchmark`, `device_control`, `reboot`, `set_operations`, `write_mib`) | `passive_discovery_violation` |
| Secret keys (`community`, `community_string`, `auth_key`, `priv_key`, `auth_passphrase`, `priv_passphrase`, `usm_auth_key`, `usm_priv_key`, `usm_password`, `credentials`, `private_key`, `password`, `passphrase`, `secret`, `api_key`, `auth_token`, `access_token`, `session_key`) | `secret_present`; rejected and **never** stored, logged, or echoed |

`passive_only` is always `true`, `read_only` is always `true`, and `compute_opt_in_granted` is always `false`.

## 4. Approved System, Entity, Host, and Interface OID Allowlist

Only approved RFC OIDs may be requested or mapped. Unapproved OIDs fail closed (`unknown_oid` pre-transport; `unknown_object` in transport responses) and are never fetched or inferred.

| OID | Name | RFC | Group | Catalog scope |
| --- | --- | --- | --- | --- |
| `1.3.6.1.2.1.1.1.0` | `sysDescr` | RFC 3418 | `system` | `hardware_catalog` |
| `1.3.6.1.2.1.1.2.0` | `sysObjectID` | RFC 3418 | `system` | `hardware_catalog` |
| `1.3.6.1.2.1.1.3.0` | `sysUpTime` | RFC 3418 | `system` | `user_data_only` |
| `1.3.6.1.2.1.1.4.0` | `sysContact` | RFC 3418 | `system` | `user_data_only` |
| `1.3.6.1.2.1.1.5.0` | `sysName` | RFC 3418 | `system` | `user_data_only` |
| `1.3.6.1.2.1.1.6.0` | `sysLocation` | RFC 3418 | `system` | `user_data_only` |
| `1.3.6.1.2.1.1.7.0` | `sysServices` | RFC 3418 | `system` | `hardware_catalog` |
| `1.3.6.1.2.1.47.1.1.1.2` | `entPhysicalDescr` | RFC 4133 | `entity` | `hardware_catalog` |
| `1.3.6.1.2.1.47.1.1.1.3` | `entPhysicalVendorType` | RFC 4133 | `entity` | `hardware_catalog` |
| `1.3.6.1.2.1.47.1.1.1.5` | `entPhysicalClass` | RFC 4133 | `entity` | `hardware_catalog` |
| `1.3.6.1.2.1.47.1.1.1.7` | `entPhysicalName` | RFC 4133 | `entity` | `hardware_catalog` |
| `1.3.6.1.2.1.47.1.1.1.8` | `entPhysicalHardwareRev` | RFC 4133 | `entity` | `hardware_catalog` |
| `1.3.6.1.2.1.47.1.1.1.9` | `entPhysicalFirmwareRev` | RFC 4133 | `entity` | `software_catalog` |
| `1.3.6.1.2.1.47.1.1.1.10` | `entPhysicalSoftwareRev` | RFC 4133 | `entity` | `software_catalog` |
| `1.3.6.1.2.1.47.1.1.1.11` | `entPhysicalSerialNum` | RFC 4133 | `entity` | `user_data_only` |
| `1.3.6.1.2.1.47.1.1.1.12` | `entPhysicalMfgName` | RFC 4133 | `entity` | `hardware_catalog` |
| `1.3.6.1.2.1.47.1.1.1.13` | `entPhysicalModelName` | RFC 4133 | `entity` | `hardware_catalog` |
| `1.3.6.1.2.1.47.1.1.1.14` | `entPhysicalAlias` | RFC 4133 | `entity` | `user_data_only` |
| `1.3.6.1.2.1.47.1.1.1.15` | `entPhysicalAssetID` | RFC 4133 | `entity` | `user_data_only` |
| `1.3.6.1.2.1.47.1.1.1.16` | `entPhysicalIsFRU` | RFC 4133 | `entity` | `hardware_catalog` |
| `1.3.6.1.2.1.47.31.*` | `entPhysicalTable` (WP17 alias) | RFC 4133 | `entity` | `hardware_catalog` (except `.11` serial) |
| `1.3.6.1.2.1.47.31.1.1.1.11` | `entPhysicalSerialNum` (WP17 alias) | RFC 4133 | `entity` | `user_data_only` |
| `1.3.6.1.2.1.25.3.*` | `hrDeviceTable` | RFC 2790 | `host_device` | `hardware_catalog` |
| `1.3.6.1.2.1.25.6.*` | `hrSWInstalledTable` | RFC 2790 | `host_software` | `software_catalog` |
| `1.3.6.1.2.1.2.2.1.6` | `ifPhysAddress` | RFC 1213 | `interface` | `user_data_only` |

## 5. Transport Failure, Timeout, and Unknown Object Semantics

- **Timeout:** `SnmpTimeoutError` / `TimeoutError` or `status: "timeout"` from the test transport yields `valid: false`, `status: "timeout"`, `error.code: "transport_timeout"`, `observation: null`, and `catalog_projection: null`.
- **Unknown object (full failure):** Requesting an unapproved OID (`unknown_oid`), receiving an unapproved OID in varbinds (`unknown_object`), receiving `status: "unknown_object"`, or receiving SNMP exceptions (`noSuchObject`, `noSuchInstance`, `endOfMibView`) on all returned varbinds fails closed with `valid: false`, `status: "unknown_object"`.
- **Unknown object (partial varbind exception):** When some approved OIDs succeed and one or more approved OIDs return `noSuchObject` / `noSuchInstance` / `endOfMibView`, the unverified objects are recorded explicitly in `unverified_objects`, `observation.quality.state` is `"partial"` (`reasons` includes `"unknown_object_partial"`), and missing fields are never inferred.

## 6. Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`)

- **`user_data` (`observation`)**: Conforms to `schemas/observations/v1.json` (`schema_version: "1.0.0"`, `catalog_id: null`, `match_confidence: null`, validated UUIDs, UTC `observed_at`/`ingested_at` with `ingested_at >= observed_at`), retaining source payload lineage (`raw_payload_sha256`, `varbinds`, `endpoint`, `authorization_id`).
- **`hardware_catalog` (`catalog_projection.hardware_catalog`)**: Unit-free system/entity/host-device product metadata (`admissible` true only when catalog-safe hardware fields are present).
- **`software_catalog` (`catalog_projection.software_catalog`)**: Unit-free firmware/software metadata (`entPhysicalFirmwareRev`, `entPhysicalSoftwareRev`, `hrSWInstalledTable`).
- **`redacted`**: Unit-specific identifiers (`sysName`, `sysContact`, `sysLocation`, `sysUpTime`, `entPhysicalSerialNum`, `entPhysicalAlias`, `entPhysicalAssetID`, `ifPhysAddress`), `device_id`, `source_id`, `observation_id`, and `endpoint` never appear in `hardware_catalog` or `software_catalog` (enforced by `_assert_no_unit_identifiers`).

## 7. Enforcement

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp18_map_owner_authorized_read_only_s.py
```
