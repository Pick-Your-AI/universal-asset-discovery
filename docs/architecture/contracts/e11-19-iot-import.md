# E11-19: Opt-In IoT Controller Inventory Import Contract

Contract for `UAD-E11-WP19-T01` ([#842](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/842)).
Parent: `UAD-E11-WP19` ([#822](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/822)) · subtasks `UAD-E11-WP19-T01-ST01` ([#863](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/863)), `UAD-E11-WP19-T01-ST02` ([#864](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/864)).

Defines how `collectors/iot/import/` imports opt-in IoT fleet inventory from an existing, signed, owner-approved IoT controller export into `user_data` observation envelopes (`schemas/observations/v1.json`) and unit-free `hardware_catalog` / `software_catalog` projections while keeping controller capability and device firmware independently sourced and enforcing zero beacon tracking, zero unsolicited discovery, and zero raw private addresses.

- Implementation: `collectors/iot/import/e11_wp19_iot_import.py` (Python 3.12+ standard library only)
- Synthetic fixtures: `collectors/iot/import/e11_wp19_iot_fixtures.json`
- Contract suite: `tests/contracts/test_e11_wp19_import_opt_inventory_from_existi.py`

## 1. Pinned References and Platform Honesty Boundary

| Topic | Pinned reference (checked 2026-12-07 UTC) |
| --- | --- |
| Private IPv4 address space (rejected) | https://www.rfc-editor.org/rfc/rfc1918 |
| IPv4 link-local addresses (rejected) | https://www.rfc-editor.org/rfc/rfc3927 |
| Unique Local IPv6 addresses (rejected) | https://www.rfc-editor.org/rfc/rfc4193 |
| Shared CGNAT IPv4 space (rejected) | https://www.rfc-editor.org/rfc/rfc6598 |
| CoAP constrained IoT protocol | https://www.rfc-editor.org/rfc/rfc7252 |
| MUD controller capability separation | https://www.rfc-editor.org/rfc/rfc8520 |

`project/platform-matrix.yaml` marks `IoT devices` as `not-yet-verified` with `evidence: null`. This offline import contract verifies synthetic controller export processing only and does not promote `project/platform-matrix.yaml` without approved lab/controller evidence.

## 2. Opt-In Approved Export and Passive Boundary (ADR 0002)

`import_iot_inventory(export, *, allowed_source_ids=None, allowed_controller_ids=None, signature_key=...)` is pure offline payload validation with zero network I/O, zero subprocess calls, and zero wireless/RF scanning:

- **Bounded allowlists:** `schema_version` must equal `"1.0.0"`, `source_id` (UUID) must be in `allowed_source_ids` (`out_of_allowlist_source`), and `controller_id` must be in `allowed_controller_ids` (`out_of_allowlist_controller`).
- **HMAC-SHA256 verification:** `signature` is verified in-memory over the canonical export (`signature` excluded). `signature_key` is never stored, logged, or echoed; missing, empty, or mismatched signatures fail closed (`invalid_signature`).
- **Approved export mode only:** `export_mode` must equal `"approved_controller_export"`. Modes such as `beacon_scan`, `ble_advertisement_sniff`, `mdns_sweep`, `ssdp_probe`, `unsolicited_discovery`, `active_poll`, or `arp_scan` fail closed (`unsolicited_discovery_disallowed`).
- **No beacon tracking or unsolicited discovery:** Keys such as `beacon`, `beacons`, `ibeacon`, `eddystone`, `ble_scan`, `ble_advertisement`, `rf_scan`, `wifi_probe`, `probe_request`, `mdns_sweep`, `ssdp_discovery`, `upnp_probe`, `arp_scan`, `subnet_scan`, `unsolicited_discovery`, `promiscuous_capture`, `scan_ranges`, or `target_ranges` anywhere in the export fail closed (`beacon_or_unsolicited_discovery_disallowed`).
- **Separate compute opt-in:** `passive_discovery_only` is always `true` and `compute_opt_in_granted` is always `false`. Setting `compute_opt_in` to anything other than `false` or including workload/control keys (`start_compute`, `attach_project`, `workload`, `benchmark`, `device_control`, `firmware_flash`, `ota_push`, `reboot_device`, `set_state`, `command_dispatch`, `actuator_write`) fails closed (`passive_discovery_violation`).
- **Zero secrets:** Credential-bearing keys (`api_key`, `auth_token`, `password`, `private_key`, `psk`, `wifi_password`, `zigbee_network_key`, `matter_fabric_key`, `pairing_pin`, etc.) fail closed (`secret_present`) and are never echoed or stored.

## 3. Independent Sourcing of Controller Capability and Device Firmware

Controller capability and device firmware must come from independent provenance records and never be inferred from one another or from hardware SKU:

1. **`controller_capability`** requires its own `source_id` (UUID), `source_record_id`, `controller_family`, `controller_version`, `observed_at`, `supported_protocols` (`matter`, `zigbee`, `thread`, `lwm2m`, `coap`, `mqtt-opt-in`), `export_surface: "read_only_opt_in_inventory"`, and boolean `verified`.
2. **Device `firmware`** requires an independent `source_id` (UUID) and `source_record_id` whenever `status == "observed"` (`missing_independent_firmware_source`).
3. **Conflation fails closed (`firmware_capability_conflated`):**
   - `firmware.source_id == controller_capability.source_id`
   - `firmware.source_record_id == controller_capability.source_record_id`
   - `firmware.derived_from_controller: true` or `controller_capability.derived_from_device_firmware: true`

## 4. Zero Raw Private Addresses

Raw private network and link-layer addresses are prohibited across all export surfaces and fail closed (`raw_private_address_disallowed`) without ever being stored or echoed:

- Forbidden keys: `private_ip`, `ip_address`, `lan_ip`, `local_ip`, `endpoint_ip`, `ipv4`, `ipv6`, `mac`, `mac_address`, `mac_addresses`, `bssid`, `ble_address`, `bd_addr`, `eui48`, `eui64`, `ieee_address`, `hwaddr`, `link_local_address`, `ula_address`.
- Forbidden literal values (detected across string fields): RFC 1918 private IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 6598 CGNAT (`100.64.0.0/10`), RFC 3927 link-local (`169.254.0.0/16`), loopback (`127.0.0.0/8`, `::1`), RFC 4193 IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`), and raw MAC/EUI-48/EUI-64 addresses.

## 5. Consent Boundaries, Duplicate SKUs, and Unknown Firmware

- **Consent withdrawn:**
  - Export-level withdrawal or inactive consent (`consent.status != "active"` or `consent.opt_in != true` or `revoked_at != null`) denies the entire import (`status: "denied"`, `consent_withdrawn`, zero observations, zero catalog projections).
  - Per-device withdrawal inside a multi-device fleet export excludes that device cleanly (`excluded_devices` records `device_id`, `reason: "consent_withdrawn"`, `payload_retained: false`, `catalog_projected: false`) while admitting consented devices (`status: "partial"`). If every device is withdrawn, the import denies with `consent_withdrawn`.
- **Duplicate SKU across distinct units:**
  - Multiple physical devices with distinct `device_id` UUIDs sharing the same hardware `sku` produce **separate `user_data` observations** (never collapsed).
  - `hardware_catalog` projects a single unit-free product entry per consistent SKU (`observed_unit_count >= 2`, `duplicate_sku_observed: true`, `admissible: true`). If units with the same SKU disagree on `manufacturer`, `model`, `hardware_revision`, or `device_category`, observations record `quality.state: "conflicting"` (`"sku_metadata_conflict"`) and `hardware_catalog` marks the SKU `admissible: false`, `conflict: true`.
  - Duplicate `device_id` or `observation_id` within the same export fails closed (`duplicate_device_id` / `duplicate_observation_id`).
- **Unknown firmware:**
  - Unknown or unverified firmware must keep `version: null` (non-null coerced values like `"0.0.0"` fail closed with `explicit_unknown_requires_null`).
  - `user_data` records `firmware.version: null`, `unverified_fields: ["firmware.version"]`, and `quality.state: "partial"`. `software_catalog` marks the firmware entry `unverified: true`, `admissible: false` without blocking independent `hardware_catalog` SKU projection.

## 6. Three-Collection Separation (`user_data`, `hardware_catalog`, `software_catalog`)

- **`user_data` (`observations`):** Conforms strictly to `schemas/observations/v1.json` (`catalog_id: null`, `match_confidence: null`, validated UUIDs for `source_id`, `device_id`, `observation_id`, UTC `observed_at <= ingested_at`, `raw_payload_sha256`, verbatim non-sensitive `raw_value`, and explicit `unverified_fields`).
- **`hardware_catalog` (`catalog_projection.hardware_catalog`):** Unit-free product class metadata (`sku`, `manufacturer`, `model`, `hardware_revision`, `device_category`, `observed_unit_count`, `duplicate_sku_observed`, `conflict`, `admissible`). Never receives `device_id`, `observation_id`, `tenant_id`, `controller_unit_ref`, `serial_number`, or firmware fields.
- **`software_catalog` (`catalog_projection.software_catalog`):** Unit-free entries separated by `role` (`"controller_capability"` vs `"device_firmware"`), each retaining its independent provenance (`source_id`, `source_record_id`) and admissibility.

## 7. Error Codes

| Code | Trigger |
| --- | --- |
| `out_of_allowlist_source` / `out_of_allowlist_controller` | Unlisted `source_id` or `controller_id` |
| `unsupported_schema_version` | `schema_version != "1.0.0"` |
| `invalid_signature` | Missing, empty, or invalid HMAC-SHA256 signature |
| `consent_withdrawn` / `consent_not_granted` | Export-level or all-device consent withdrawn/inactive |
| `beacon_or_unsolicited_discovery_disallowed` | Beacon tracking or unsolicited scan keys present |
| `unsolicited_discovery_disallowed` | Disallowed `export_mode` |
| `raw_private_address_disallowed` | Raw private IP or MAC/EUI address key or literal |
| `passive_discovery_violation` | `compute_opt_in != false` or active control/workload keys |
| `secret_present` | Credential or key material present |
| `firmware_capability_conflated` | Shared provenance or derived-from flag between capability & firmware |
| `missing_independent_firmware_source` | Observed firmware lacking independent `source_id`/`source_record_id` |
| `explicit_unknown_requires_null` | Unknown/unverified firmware with non-null `version` |
| `capability_protocol_mismatch` | Device protocol unsupported by `controller_capability` |
| `duplicate_device_id` / `duplicate_observation_id` | Duplicate physical device or observation UUID in export |
| `unknown_extension` | Unrecognized field at any level |
| `missing_field` / `invalid_type` / `invalid_value` / `invalid_uuid` / `invalid_timestamp` / `timestamp_skew` | Structural or temporal contract violation |

## 8. Enforcement

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e11_wp19_import_opt_inventory_from_existi.py
```
